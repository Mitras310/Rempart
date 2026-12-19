"""Liste des programmes officiels de Rempart, tirée des catalogues publics Scoop (licence Unlicense).

Usage : python -I scripts/programmes-officiels.py <dossier des archives Main.zip et Extras.zip>

Les archives sont celles de https://github.com/ScoopInstaller/Main et /Extras (branche master). Seules les empreintes SHA-256
de fichiers servis en https sont gardées. La liste ne fait taire que l'avis du modèle de détection, pour un fichier exact ; les
outils souvent détournés par les pirates en sont écartés : ils restent jugés comme n'importe quel inconnu.
"""
import collections
import json
import os
import re
import sys
import zipfile

SORTIE = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src', 'Rempart.Core', 'Engine', 'Ml', 'Model', 'programmes-officiels')
GENRES = {'exe', 'msi', 'msix', 'zip', '7z', 'rar', 'gz', 'tgz', 'xz', 'zst', 'cab', 'nupkg', ''}

# Mots du nom ou de la description : contrôle à distance, tunnels, mineurs, attaque, vol de mots de passe, injection, camouflage.
DETOURNES = re.compile(
    r'\b(miners?|mining|keylog\w*|passwords? (?:recover|reveal|crack|view|dump)\w*|recover\w* (?:\w+ )?passwords?|crack\w*|brute.?forc\w*|'
    r'exploit\w*|pentest\w*|penetration|hack(?:s|ers?|ing|able)?|remote|reverse|tunnel\w*|inject\w*|activat\w*|keygen|spoof\w*|bypass\w*|'
    r'dump\w*|stealth|payload|c2|red team|offensive|security (?:test|assess|audit)\w*|sniff\w*|cheat\w*|trainer|prox(?:y|ies|ychains)|vpn|'
    r'debloat\w*|defender|uac|privileges?|elevat\w*|obfuscat\w*|packer|unpack\w*|screen ?shar\w*|rdp|vnc|ssh|socks\d?|censorship|'
    r'firewall|antivirus|macro|automat(?:ion|e) (?:of )?(?:mouse|keyboard)|run as|trustedinstaller|process (?:hacker|monitor|manager)|kernel|driver)\b', re.I)
NOMS = re.compile(
    r'^(xmrig|nbminer|.*miner.*|anydesk|rustdesk|teamviewer|.*vnc.*|ngrok|frp|chisel|rathole|bore|cloudflared|gost|nps|plink|putty.*|kitty|'
    r'nc|ncat|netcat|nmap|masscan|hashcat|john.*|hydra|sqlmap|metasploit.*|gobuster|ffuf|nuclei|trojan.*|v2ray.*|xray.*|sing-box.*|clash.*|'
    r'shadowsocks.*|nircmd|rclone.*|megacmd|autohotkey.*|autoit.*|processhacker.*|systeminformer.*|process-hacker.*|psexec|paexec|nssm|winsw|'
    r'defendnot|sudo|gsudo|runasti|nsudo|.*loader.*|.*injector.*|cheat-engine|mpress|upx|themida|.*activator.*|hollows-hunter|pe-sieve|'
    r'mimikatz|lazagne|.*hound|impacket.*|responder|evil.*|ventoy|tor|tor-browser|i2p.*|psiphon.*|lantern)$', re.I)


def fiches(chemin):
    """Adresses et empreintes de chaque fiche d'un catalogue."""
    with zipfile.ZipFile(chemin) as z:
        for info in z.infolist():
            parts = info.filename.split('/')
            if len(parts) != 3 or parts[1] != 'bucket' or not parts[2].endswith('.json') or info.file_size > 2_000_000:
                continue
            try:
                fiche = json.loads(z.read(info).decode('utf-8-sig'))
            except ValueError:
                continue
            for source in [fiche] + [v for v in (fiche.get('architecture') or {}).values() if isinstance(v, dict)]:
                url, sha = source.get('url'), source.get('hash')
                if url is None or sha is None:
                    continue
                for u, h in zip(url if isinstance(url, list) else [url], sha if isinstance(sha, list) else [sha]):
                    yield parts[2][:-5], str(fiche.get('description') or ''), u, h.strip().lower()


def main(dossier):
    gardees, compte = set(), collections.Counter()
    ecartes = set()
    for nom in ('Main', 'Extras'):
        for programme, description, url, sha in fiches(os.path.join(dossier, nom + '.zip')):
            compte['lues'] += 1
            m = re.fullmatch(r'(?:sha256:)?([0-9a-f]{64})', sha)
            base = url.partition('#/')[0].split('?')[0].lower()
            genre = re.search(r'\.([a-z][a-z0-9]{1,5}|7z)$', base.rsplit('/', 1)[-1])
            if not m or not url.lower().startswith('https://') or (genre.group(1) if genre else '') not in GENRES:
                compte['autre empreinte, adresse ou genre'] += 1
            elif NOMS.match(programme) or DETOURNES.search(description) or DETOURNES.search(programme.replace('-', ' ')):
                compte['outils écartés'] += 1
                ecartes.add(programme)
            else:
                gardees.add(m.group(1))
    # 16 octets par empreinte, triées : assez pour qu'aucun autre fichier ne puisse être fabriqué avec la même.
    with open(SORTIE + '.bin', 'wb') as f:
        f.write(b''.join(sorted(bytes.fromhex(h)[:16] for h in gardees)))
    print(dict(compte))
    print(len(gardees), 'empreintes gardées ;', len(ecartes), 'programmes écartés :', ', '.join(sorted(ecartes)))


if __name__ == '__main__':
    main(sys.argv[1])
