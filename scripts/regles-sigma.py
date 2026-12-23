"""Traduit les règles Sigma (SigmaHQ, licence DRL 1.1) en un fichier compact que Rempart lit au démarrage du service.

  python -I -X utf8 scripts/regles-sigma.py <regles.zip brouillé> <sortie .bin> [ignorer.txt]

L'archive « sigma_all_rules.zip » (https://github.com/SigmaHQ/sigma/releases) est rangée brouillée (chaque octet XOR 0x5A) et n'est
jamais décompressée sur le disque : elle est pleine de commandes d'attaque, que les antivirus prendraient pour des attaques. La
sortie est brouillée de la même façon. Auteur, titre et numéro de chaque règle sont gardés : la licence demande de les citer.
« ignorer.txt » : numéros de règles (un par ligne) écartées parce qu'elles se déclenchent sur des Windows sains.
"""
import base64
import collections
import gzip
import io
import json
import re
import sys
import zipfile

import yaml

MASK = bytes(b ^ 0x5A for b in range(256))
FIELDS = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName", "Description", "Product", "Company", "IntegrityLevel", "User",
          "ScriptBlockText", "TargetObject", "Details", "TargetFilename", "PipeName", "QueryName", "ImageLoaded", "Signed", "CurrentDirectory", "Hashes", "ParentUser",
          "LogonId", "FileVersion", "GrandParentImage", "Provider_Name"]
KNOWN = set(FIELDS[:15])          # champs que Rempart sait remplir
# Rempart ne sait dire qui a écrit un fichier ou une clé du registre qu'à certains endroits : ces familles de règles attendent.
CATEGORIES = {"process_creation": 0, "ps_script": 1}
LEVELS = {"medium": 1, "high": 2, "critical": 3}
DASHES = ["-", "/", "\u2013", "\u2014", "\u2015"]


class Unsupported(Exception):
    pass


def plain(value):
    """Texte Sigma → (texte sans échappement, joker présent ?, expression régulière équivalente)."""
    out, rx, wild, i = [], [], False, 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(value[i + 1]); rx.append(re.escape(value[i + 1])); i += 2; continue
        if c == "*": wild = True; rx.append(".*")
        elif c == "?": wild = True; rx.append(".")
        else: rx.append(re.escape(c))
        out.append(c); i += 1
    return "".join(out), wild, "".join(rx)


def windash(text):
    """« -opt » s'écrit aussi « /opt », « –opt »… : une variante par tiret, sur le premier tiret d'option rencontré."""
    m = re.search(r"(?:^|(?<=\s))[-/](?=\w)", text)
    return [text] if not m else [text[:m.start()] + d + text[m.end():] for d in DASHES]


def offsets(data):
    out = []
    for shift, cut in ((0, 0), (1, 2), (2, 3)):
        enc = base64.b64encode(b"\0" * shift + data)
        tail = {0: 0, 1: -3, 2: -2}[(len(data) + shift) % 3]
        out.append(enc[cut:len(enc) + tail if tail else None].decode())
    return out


def condition(key, value):
    field, *mods = key.split("|")
    if field not in FIELDS:
        raise Unsupported("champ " + field)
    values = value if isinstance(value, list) else [value]
    every = "all" in mods; mods = [m for m in mods if m != "all"]
    op = next((m for m in mods if m in ("contains", "startswith", "endswith", "re", "cidr", "exists", "fieldref", "lt", "gt", "cased")), "is")
    if op in ("cidr", "exists", "fieldref", "lt", "gt", "cased"):
        raise Unsupported("modificateur " + op)
    sensitive = 0
    groups = []
    for v in values:
        if v is None:
            groups.append(("null", [""])); continue
        v = str(v)
        if op == "re":
            groups.append(("re", [("(?i)" if "i" in mods else "") + v])); continue
        if any(m.startswith("base64") for m in mods):
            raw = plain(v)[0].encode("utf-16-le" if "wide" in mods or "utf16le" in mods else "utf-8")
            groups.append(("Contains", offsets(raw) if "base64offset" in mods else [base64.b64encode(raw).decode()])); continue
        text, wild, rx = plain(v)
        if wild:
            rx = {"contains": rx, "startswith": "^" + rx, "endswith": rx + "$", "is": "^" + rx + "$"}[op]
            groups.append(("re", ["(?is)" + rx])); continue
        texts = windash(text) if "windash" in mods else [text]
        groups.append((op, [t.lower() for t in texts]))
    code = {"is": "=", "contains": "~", "startswith": "<", "endswith": ">", "re": "r", "null": "0", "Contains": "B"}
    f = FIELDS.index(field)
    if every:
        return [[f, code[o], vs] for o, vs in groups]
    # même opérateur : une seule liste d'alternatives ; opérateurs mêlés : alternatives séparées
    merged = collections.OrderedDict()
    for o, vs in groups:
        merged.setdefault(o, []).extend(vs)
    if len(merged) == 1:
        o, vs = next(iter(merged.items()))
        return [[f, code[o], vs]]
    return [[f, "|", [[code[o], vs] for o, vs in merged.items()]]]


def selection(s):
    """→ liste d'alternatives, chacune étant une liste de conditions à réunir."""
    if isinstance(s, dict):
        return [[c for k, v in s.items() for c in condition(k, v)]]
    if isinstance(s, list):
        out = []
        for x in s:
            if not isinstance(x, dict):
                raise Unsupported("mot sans champ")
            out += selection(x)
        return out
    raise Unsupported("sélection")


def expression(text, names):
    tokens = re.findall(r"\(|\)|[^\s()]+", text); pos = 0

    def peek(): return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def group(kind, pattern):
        hit = [i for i, n in enumerate(names) if pattern == "them" and not n.startswith("_") or re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), n)]
        if not hit:
            raise Unsupported("groupe vide " + pattern)
        return [kind] + hit if len(hit) > 1 else hit[0]

    def atom():
        t = take()
        if t == "(":
            e = either()
            if take() != ")": raise Unsupported("parenthèse")
            return e
        if t.lower() == "not": return ["!", atom()]
        if t.lower() in ("1", "any", "all") and peek() == "of":
            take(); return group("&" if t.lower() == "all" else "|", take())
        if t not in names: raise Unsupported("nom " + t)
        return names.index(t)

    def both():
        e = [atom()]
        while peek() == "and": take(); e.append(atom())
        return e[0] if len(e) == 1 else ["&"] + e

    def either():
        e = [both()]
        while peek() == "or": take(); e.append(both())
        return e[0] if len(e) == 1 else ["|"] + e

    e = either()
    if pos != len(tokens): raise Unsupported("fin de condition")
    return e


def negated(e, inside=False, out=None):
    out = set() if out is None else out
    if isinstance(e, int):
        if inside: out.add(e)
    else:
        for x in e[1:]: negated(x, inside ^ (e[0] == "!"), out)
    return out


def main():
    raw = open(sys.argv[1], "rb").read().translate(MASK)
    skip = {l.split("#")[0].strip() for l in open(sys.argv[3], encoding="utf-8")} if len(sys.argv) > 3 else set()
    archive = zipfile.ZipFile(io.BytesIO(raw)); loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    rules, why, kept = [], collections.Counter(), collections.Counter()
    version = ""
    for name in archive.namelist():
        if name.lower().endswith("version.txt"): version = archive.read(name).decode("utf-8", "replace").strip()
        if not name.endswith(".yml"): continue
        r = yaml.load(archive.read(name), Loader=loader); source = r.get("logsource", {})
        kind = CATEGORIES.get(source.get("category"))
        if source.get("product") != "windows" or kind is None or r["level"] not in LEVELS or r["id"] in skip: continue
        try:
            names = [n for n in r["detection"] if n not in ("condition", "timeframe")]
            sel = [selection(r["detection"][n]) for n in names]
            conds = r["detection"]["condition"]
            expr = expression(conds if isinstance(conds, str) else " or ".join(f"({c})" for c in conds), names)
            # Une exception que Rempart ne sait pas vérifier (champ inconnu) laisserait passer des fausses alertes : règle écartée.
            for i in negated(expr):
                if any(FIELDS[c[0]] not in KNOWN for alt in sel[i] for c in alt): raise Unsupported("exception invérifiable")
            tags = sorted({t.split(".", 1)[1].upper() for t in r.get("tags", []) if re.fullmatch(r"attack\.t\d{4}(?:\.\d{3})?", t)}, key=len, reverse=True)
            rules.append({"i": r["id"], "t": r["title"], "a": r.get("author") or "SigmaHQ", "l": LEVELS[r["level"]], "k": kind, "m": tags[0] if tags else "", "s": sel, "q": expr})
            kept[source["category"], r["level"]] += 1
        except Unsupported as e:
            why[str(e)] += 1
    rules.sort(key=lambda x: (x["k"], x["i"]))
    data = json.dumps({"source": "SigmaHQ, Detection Rule License 1.1, https://github.com/SigmaHQ/sigma", "version": version, "fields": FIELDS, "rules": rules},
                      ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    out = gzip.compress(data, 9, mtime=0).translate(MASK)
    open(sys.argv[2], "wb").write(out)
    print(len(rules), "règles,", len(out) // 1024, "Ko"); print(dict(kept)); print("écartées :", why.most_common(12))


if __name__ == "__main__":
    main()
