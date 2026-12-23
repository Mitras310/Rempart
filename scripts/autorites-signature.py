"""Prépare les données de Rempart sur les certificats de signature de programmes (à relancer avant chaque version publiée).

  python -X utf8 scripts/autorites-signature.py <liste de programmes signés> <archive NDSS 2026>

Écrit dans src/Rempart.Core/Engine/Trust :
  autorites.tsv.gz             autorités qui signent des programmes : adresse de leur liste officielle de certificats retirés
                               (CRL) et leur certificat, avec lequel Rempart vérifie que la liste vient bien d'elles ;
  certificats-detournes.bin    empreintes (8 octets) des certificats qui ont servi à signer des virus, d'après l'étude
                               « Understanding the Status and Strategies of the Code Signing Abuse Ecosystem » (NDSS 2026,
                               https://doi.org/10.5281/zenodo.17666996, licence MIT).

Dépendance : asn1crypto. Ne lit que des certificats publics.
"""
import base64
import concurrent.futures as cf
import csv
import gzip
import hashlib
import io
import os
import struct
import sys
import urllib.parse
import urllib.request
import zipfile

from asn1crypto import cms, crl, x509

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "Rempart.Core", "Engine", "Trust")

# Autorités de signature de programmes qui publient encore, même si aucun programme de la liste n'en vient.
MICROSOFT = [f"http://www.microsoft.com/pkiops/crl/Microsoft ID Verified CS {kind} CA {n:02d}.crl" for kind in ("EOC", "AOC") for n in range(1, 9)]
OTHERS = {
    "http://ccsca2021.crl.certum.pl/ccsca2021.crl": "http://repository.certum.pl/ccsca2021.cer",
    "http://crl.sectigo.com/SectigoPublicCodeSigningCAE36.crl": "http://crt.sectigo.com/SectigoPublicCodeSigningCAE36.crt",
    "http://crl.sectigo.com/SectigoPublicCodeSigningCAEVE36.crl": "http://crt.sectigo.com/SectigoPublicCodeSigningCAEVE36.crt",
    "http://crls.ssl.com/SSLcom-SubCA-codeSigning-ECC-384-R2.crl": "http://cert.ssl.com/SSLcom-SubCA-codeSigning-ECC-384-R2.cer",
}
# Autorités générales (sites web) ou internes à un éditeur : hors sujet.
SKIP = ("go daddy", "starfield", ".net foundation", "intel external", "marketplace", "sih signing", "ame cs", "azure rsa", "discord", "tvcorp", "microsoft windows",
        "microsoft code signing", "windows production", "microsoft windows production")


def fetch(url, limit=30 << 20):
    request = urllib.request.Request(urllib.parse.quote(url, safe=":/%()"), headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=15) as answer:
        return answer.read(limit)


def certificates(path):
    """Certificats contenus dans la signature d'un programme."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
            pe = struct.unpack_from("<I", head, 60)[0]
            f.seek(pe)
            header = f.read(300)
            if header[:4] != b"PE\0\0":
                return []
            table = 24 + (112 if struct.unpack_from("<H", header, 24)[0] == 0x20B else 96) + 32
            offset, size = struct.unpack_from("<II", header, table)
            if not offset or not 8 < size < 4 << 20:
                return []
            f.seek(offset)
            blob = f.read(size)
        signed = cms.ContentInfo.load(blob[8:struct.unpack_from("<I", blob, 0)[0]])["content"]
        return [c.chosen.dump() for c in signed["certificates"]]
    except Exception:
        return []


def name_of(certificate):
    n = certificate.issuer.native
    return n.get("common_name") or n.get("organizational_unit_name") or ""


def load_ca(blob):
    if blob.lstrip().startswith(b"-----"):
        blob = base64.b64decode(b"".join(line for line in blob.splitlines() if b"-----" not in line))
    try:
        c = x509.Certificate.load(blob)
        _ = c.subject.native
        return [c]
    except Exception:
        return [x.chosen for x in cms.ContentInfo.load(blob)["content"]["certificates"]]


def main():
    listing, archive = sys.argv[1], sys.argv[2]
    os.makedirs(OUT, exist_ok=True)
    paths = [line.rstrip("\n") for line in open(listing, encoding="utf-8-sig") if line.strip()]
    seen, known, wanted, helpers = set(), {}, {}, {}

    def learn(der):
        if der in seen:
            return
        seen.add(der)
        c = x509.Certificate.load(der)
        if c.ca:
            known.setdefault((c.subject.dump(), c.key_identifier), c)
            return
        usage = c.extended_key_usage_value
        name = name_of(c)
        if usage is None or "code_signing" not in usage.native or any(s in name.lower() for s in SKIP):
            return
        for point in c.crl_distribution_points_value or []:
            if point.url and point.url.lower().startswith("http"):
                wanted.setdefault((c.issuer.dump(), c.authority_key_identifier), []).append(point.url)
        for access in c.authority_information_access_value or []:
            if access["access_method"].native == "ca_issuers":
                helpers.setdefault((c.issuer.dump(), c.authority_key_identifier), access["access_location"].native)

    with cf.ProcessPoolExecutor(6) as pool:
        for found in pool.map(certificates, paths, chunksize=200):
            for der in found:
                try:
                    learn(der)
                except Exception:
                    pass
    outer = zipfile.ZipFile(archive)
    inner = zipfile.ZipFile(io.BytesIO(outer.read(next(n for n in outer.namelist() if n.endswith("certs.zip")))))
    # Clé volée à un vrai éditeur : ses vrais programmes portent le même certificat. Seule la liste officielle, qui donne la date du
    # retrait, peut les distinguer : ces certificats-là ne sont pas repris ici.
    table = next(n for n in outer.namelist() if n.endswith(".csv"))
    rows = list(csv.DictReader(io.TextIOWrapper(outer.open(table), encoding="utf-8-sig", errors="replace")))
    stolen = {r["Cert MD5"].lower() for r in rows if r["Abuse Type"].startswith("Steal Certificate")}
    marks, left = set(), 0
    for n in inner.namelist():
        if n.endswith(".cer"):
            der = inner.read(n)
            if der.lstrip().startswith(b"-----"):
                der = base64.b64decode(b"".join(line for line in der.splitlines() if b"-----" not in line))
            if os.path.splitext(os.path.basename(n))[0].lower() in stolen:
                left += 1
            else:
                marks.add(hashlib.sha256(der).digest()[:8])
            try:
                learn(der)
            except Exception:
                pass
    with open(os.path.join(OUT, "certificats-detournes.bin"), "wb") as f:
        f.write(b"".join(sorted(marks)))
    print(f"certificats détournés : {len(marks)} ({left} clés volées à de vrais éditeurs laissées de côté)")

    jobs = []
    for key, urls in wanted.items():
        jobs.append((key, list(dict.fromkeys(urls)), helpers.get(key)))
    have = {u for _, urls, _ in jobs for u in urls}
    jobs += [(None, [u], u.replace("/crl/", "/certs/").replace(".crl", ".crt")) for u in MICROSOFT if u not in have]
    jobs += [(None, [u], ca) for u, ca in OTHERS.items() if u not in have]

    def work(job):
        key, urls, helper = job
        authority = known.get(key) if key else None
        for url in urls:
            try:
                listed = crl.CertificateList.load(fetch(url))
                body = listed["tbs_cert_list"]
                count = len(body["revoked_certificates"] or [])
                issuer = body["issuer"].dump()
            except Exception:
                continue
            if authority is None and helper:
                try:
                    authority = next((c for c in load_ca(fetch(helper)) if c.subject.dump() == issuer), None)
                except Exception:
                    authority = None
            if authority is None:
                authority = next((c for (subject, _), c in known.items() if subject == issuer), None)
            if authority is None:
                return url, None, count
            return url, authority, count
        return urls[0], None, -1

    lines, total = {}, 0
    with cf.ThreadPoolExecutor(20) as pool:
        for url, authority, count in pool.map(work, jobs):
            if authority is None:
                print("  écartée :", url, "(liste muette)" if count < 0 else f"({count} retirés, certificat de l'autorité introuvable)")
                continue
            if url not in lines:
                total += count
                lines[url] = base64.b64encode(authority.dump()).decode()
                print(f"  {count:6d}  {authority.subject.native.get('common_name')}")
    text = "".join(f"{url}\t{der}\n" for url, der in sorted(lines.items()))
    with open(os.path.join(OUT, "autorites.tsv.gz"), "wb") as f:
        f.write(gzip.compress(text.encode(), 9, mtime=0))
    print(f"{len(lines)} listes officielles, {total} certificats retirés ; {os.path.getsize(os.path.join(OUT, 'autorites.tsv.gz')) // 1024} Ko")


if __name__ == "__main__":
    main()
