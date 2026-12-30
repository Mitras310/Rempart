"""Rempart - plan de la collecte pour l'entraînement : quels programmes lire dans le Datalake de MalwareBazaar.

Tourne sur le PC et ne télécharge AUCUN virus : seulement la table des matières de chaque lot quotidien (noms, tailles, positions).
Le choix est fixé ici, avant tout téléchargement, par des règles écrites d'avance :
  - programmes Windows (.exe, .dll), 10 Mo au plus compressés, 40 Mo au plus une fois ouverts ;
  - étalés sur tous les jours, tirés au sort (graine fixe), au plus 3 de même taille par jour et 20 en tout (copies d'une même campagne) ;
  - jamais ceux des tests déjà faits dans la VM ;
  - EXAMEN : les plus récents, après une date de coupure ; le cerveau ne les verra jamais pendant l'entraînement.

  python -X utf8 -I plan-collecte.py index               lit les tables des matières (reprend où il en était)
  python -X utf8 -I plan-collecte.py plan [exercices] [examen]
  python -X utf8 -I plan-collecte.py examen [combien]   un examen NEUF de plus (tranches E03, E04…), mêmes règles, sans toucher aux tranches faites :
                                                        jamais un programme déjà choisi, jamais avant la date de coupure
"""
import base64, collections, concurrent.futures as cf, datetime as dt, hashlib, json, os, re, struct, sys, time, urllib.error, urllib.request

HOME = "E:/RempartLab/collecte/"
ROOT = "https://datalake.abuse.ch/malware-bazaar/"
DONE = "E:/RempartLab/to-vm/VRAIS-VIRUS/deja-testes.txt"
FIRST, CUT = "2025-01-01", "2026-11-15"      # exercices : avant CUT ; examen : après CUT
SEED = "rempart-collecte-2026-12-30"
MAX_PACKED, MAX_PLAIN = 10 << 20, 40 << 20
PROBE, SLICE = 500, 1500                     # première tranche courte, pour mesurer la durée ; les suivantes


def ask(path, span=None, tries=5):
    for i in range(tries):
        try:
            h = {"User-Agent": "Rempart-Lab/1.0"} | ({"Range": "bytes=" + span} if span else {})
            with urllib.request.urlopen(urllib.request.Request(ROOT + path, headers=h), timeout=90) as r:
                if span and r.status != 206:
                    raise OSError("le site n'envoie pas de morceaux")
                return r.headers, r.read(80 << 20)
        except urllib.error.HTTPError as e:
            if e.code == 404 or i == tries - 1:
                raise
        except (OSError, TimeoutError):
            if i == tries - 1:
                raise
        time.sleep((5, 15, 45, 120)[min(i, 3)])     # le site est fatigué : on attend


def table(day):
    """Table des matières d'un lot, gardée sur le disque. Renvoie True si elle est là."""
    out = f"{HOME}index/{day}.cd"
    if os.path.exists(out):
        return True
    try:
        h, tail = ask(f"daily/{day}.zip", "-66000")
        total = int(h["Content-Range"].split("/")[1])
        i = tail.rfind(b"PK\x05\x06"); count, size, at = struct.unpack("<HII", tail[i + 10:i + 20])
        j = tail.rfind(b"PK\x06\x06")
        if j >= 0:
            count, _, size, at = struct.unpack("<QQQQ", tail[j + 24:j + 56])
        cd = tail[len(tail) - (total - at):][:size] if total - at <= len(tail) else ask(f"daily/{day}.zip", f"{at}-{at + size - 1}")[1]
        if len(cd) != size or cd[:4] != b"PK\x01\x02":
            raise OSError("table illisible")
        with open(out + ".tmp", "wb") as f:
            f.write(cd)
        os.replace(out + ".tmp", out)
        time.sleep(0.4)
        return True
    except (OSError, KeyError, struct.error) as e:
        print(f"  {day} : {e}", flush=True)
        return False


def index():
    _, page = ask("daily/")
    today = dt.date.today().isoformat()
    days = sorted(d for d in set(re.findall(r'href="(\d{4}-\d\d-\d\d)\.zip"', page.decode("utf-8", "replace"))) if FIRST <= d < today)
    t = time.time()
    with cf.ThreadPoolExecutor(2) as ex:         # deux à la fois, doucement
        ok = sum(ex.map(table, days))
    print(f"{ok} tables sur {len(days)} jours ({days[0]} -> {days[-1]}), {time.time() - t:.0f} s")


def entries(day):
    cd = open(f"{HOME}index/{day}.cd", "rb").read(); p = 0
    while cd[p:p + 4] == b"PK\x01\x02":
        method, = struct.unpack("<H", cd[p + 10:p + 12]); packed, plain, n, e, m = struct.unpack("<IIHHH", cd[p + 20:p + 34]); at, = struct.unpack("<I", cd[p + 42:p + 46])
        name = cd[p + 46:p + 46 + n].decode("utf-8", "replace").lower(); extra = cd[p + 46 + n:p + 46 + n + e]; length = 46 + n + e + m
        q = 0
        while q + 4 <= len(extra):
            kind, size = struct.unpack("<HH", extra[q:q + 4])
            if kind == 1:
                r = q + 4
                if plain == 0xFFFFFFFF: plain, = struct.unpack("<Q", extra[r:r + 8]); r += 8
                if packed == 0xFFFFFFFF: packed, = struct.unpack("<Q", extra[r:r + 8]); r += 8
                if at == 0xFFFFFFFF: at, = struct.unpack("<Q", extra[r:r + 8])
            q += 4 + size
        yield name, method, packed, plain, at, cd[p:p + length]
        p += length


def spread(by_day, want):
    """Autant que possible chaque jour, sans dépasser le total voulu : les jours pauvres donnent tout, les autres se partagent le reste."""
    lo, hi = 0, max(map(len, by_day.values()))
    while lo < hi:
        q = (lo + hi + 1) // 2
        lo, hi = (q, hi) if sum(min(q, len(v)) for v in by_day.values()) <= want else (lo, q - 1)
    picked = [e for v in by_day.values() for e in v[:lo]]
    more = sorted((e for v in by_day.values() for e in v[lo:lo + 1]), key=lambda e: e["rang"])
    return picked + more[:want - len(picked)]


def write(name, part):
    with open(f"{HOME}tranches/{name}.tsv", "w", encoding="ascii", newline="\n") as f:
        f.write("n\tsha256\tjour\tplace\tlourd\ttaille\tfiche\n")
        for n, e in enumerate(sorted(part, key=lambda e: (e["jour"], e["place"])), 1):   # dans l'ordre du site : moins de travail pour lui
            f.write(f"{n}\t{e['sha']}\t{e['jour']}\t{e['place']}\t{e['lourd']}\t{e['taille']}\t{base64.b64encode(e['rec']).decode()}\n")
    return dict(programmes=len(part), mo=round(sum(e["lourd"] for e in part) / 2**20), jours=len({e["jour"] for e in part}))


def pools(taken=()):
    tested = set(re.findall(r"\b[0-9a-f]{64}\b", open(DONE, encoding="utf-8", errors="replace").read().lower()))
    days = sorted(f[:-3] for f in os.listdir(HOME + "index") if f.endswith(".cd"))
    seen, sizes = set(), collections.Counter(); pool = {"T": {}, "E": {}}; methods = collections.Counter(); skipped = collections.Counter()
    for day in days:
        rows, same = [], collections.Counter()
        for name, method, packed, plain, at, rec in entries(day):
            m = re.fullmatch(r"([0-9a-f]{64})\.(exe|dll)", name)
            if not m: continue
            sha = m[1]
            if packed > MAX_PACKED or plain > MAX_PLAIN: skipped["trop gros"] += 1; continue
            if sha in tested: skipped["déjà testé"] += 1; continue
            if sha in taken: skipped["déjà choisi"] += 1; continue
            if sha in seen: skipped["double"] += 1; continue
            rows.append(dict(sha=sha, jour=day, place=at, lourd=packed, taille=plain, rec=rec, methode=method, rang=hashlib.sha256((SEED + sha).encode()).hexdigest()))
        kept = []
        for e in sorted(rows, key=lambda e: e["rang"]):
            if same[e["taille"]] >= 3 or sizes[e["taille"]] >= 20: skipped["même taille"] += 1; continue
            same[e["taille"]] += 1; sizes[e["taille"]] += 1; seen.add(e["sha"]); methods[e["methode"]] += 1; kept.append(e)
        if kept: pool["E" if day > CUT else "T"][day] = kept
    return pool, days, skipped, methods


def more_exam(want=2000):
    """Après un examen raté : un autre, tiré des programmes qui restent. Les données du premier ne servent plus d'examen."""
    done = json.load(open(HOME + "plan.json", encoding="utf-8")); taken = {l.split("\t")[1] for t in done["ordre"] for l in open(f"{HOME}tranches/{t}.tsv", encoding="ascii").read().splitlines()[1:]}
    pool, days, skipped, _ = pools(taken); E = sorted(spread(pool["E"], want), key=lambda e: e["rang"]); first = max(int(t[1:]) for t in done["ordre"] if t[0] == "E") + 1
    for k, i in enumerate(range(0, len(E), 1000)):
        name = f"E{first + k:02}"; done["tranches"][name] = write(name, E[i:i + 1000]); done["ordre"].append(name); print(" ", name, done["tranches"][name])
    done["dernier"] = days[-1]
    with open(HOME + "plan.json", "w", encoding="utf-8") as f: json.dump(done, f, ensure_ascii=False, indent=1)
    print("restaient après la coupure :", sum(map(len, pool["E"].values())), "; choisis", len(E), "sur", len({e["jour"] for e in E}), "jours ; écartés", dict(skipped))


def plan(train=18000, exam=2000):
    pool, days, skipped, methods = pools()
    out = {}
    T = sorted(spread(pool["T"], train), key=lambda e: e["rang"]); E = sorted(spread(pool["E"], exam), key=lambda e: e["rang"])
    slices = [("T01", T[:PROBE])] + [(f"E{i // 1000 + 1:02}", E[i:i + 1000]) for i in range(0, len(E), 1000)]
    slices += [(f"T{k + 2:02}", T[i:i + SLICE]) for k, i in enumerate(range(PROBE, len(T), SLICE))]
    os.makedirs(HOME + "tranches", exist_ok=True)
    if os.path.isdir(HOME + "faits") and os.listdir(HOME + "faits"): raise SystemExit("Une collecte est commencée : le plan ne change plus.")
    for f in os.listdir(HOME + "tranches"): os.remove(HOME + "tranches/" + f)
    for name, part in slices:
        out[name] = write(name, part)
    with open(HOME + "plan.json", "w", encoding="utf-8") as f:
        json.dump(dict(graine=SEED, premier=FIRST, coupure=CUT, dernier=days[-1], ordre=[s for s, _ in slices], tranches=out), f, ensure_ascii=False, indent=1)
    print("disponibles : exercices", sum(map(len, pool["T"].values())), "examen", sum(map(len, pool["E"].values())), "| écartés", dict(skipped), "| compression", dict(methods))
    print("exercices", len(T), "sur", len({e["jour"] for e in T}), "jours ; examen", len(E), "sur", len({e["jour"] for e in E}), f"jours ; {sum(v['mo'] for v in out.values()) / 1024:.1f} Go")
    for k in out: print(" ", k, out[k])


if __name__ == "__main__":
    if sys.argv[1:2] == ["index"]: index()
    elif sys.argv[1:2] == ["plan"]: plan(*map(int, sys.argv[2:4]))
    elif sys.argv[1:2] == ["examen"]: more_exam(*map(int, sys.argv[2:3]))
    else: print(__doc__)
