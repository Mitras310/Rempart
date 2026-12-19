using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Rempart.Core.Engine.Scripts;

/// <summary>
/// Faux décors « Node.js » et « page web » du bac à sable. Un virus écrit pour Node (faux paquet, faux test d'embauche) ou une
/// fausse page de vérification ne fait rien sous Windows Script Host : il faut lui présenter ce qu'il attend. Tout est imité
/// (fichiers, Internet, programmes, presse-papiers) et noté, rien n'est fait. Les réponses d'Internet portent une marque :
/// la retrouver dans un texte exécuté prouve que le script exécute ce qu'on lui envoie.
/// </summary>
public static partial class ScriptEmulator
{
    private const int MaxInflatedBytes = 16_000_000;

    /// <summary>Marque des réponses d'Internet imaginaires (un commentaire JavaScript : l'exécuter ne fait rien).</summary>
    internal const string ReceivedMark = "/*contenu-recu-d-internet*/";

    private static string InflateBase64(string? b64)
    {
        byte[] data;
        try
        {
            data = Convert.FromBase64String(b64 ?? "");
        }
        catch (FormatException)
        {
            return "";
        }

        foreach (var open in new Func<Stream, Stream>[]
                 {
                     s => new GZipStream(s, CompressionMode.Decompress), s => new ZLibStream(s, CompressionMode.Decompress),
                     s => new DeflateStream(s, CompressionMode.Decompress), s => new BrotliStream(s, CompressionMode.Decompress)
                 })
        {
            try
            {
                using var source = open(new MemoryStream(data, writable: false));
                using var result = new MemoryStream();
                byte[] buffer = new byte[65536];
                int read;
                while (result.Length < MaxInflatedBytes && (read = source.Read(buffer)) > 0)
                {
                    result.Write(buffer, 0, read);
                }

                if (result.Length > 0)
                {
                    return Convert.ToBase64String(result.GetBuffer(), 0, (int)result.Length);
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException or IOException)
            {
                // pas ce format : le suivant
            }
        }

        return "";
    }

    /// <summary>Déchiffre le contenu qu'un script transporte avec sa propre clé (AES, modes CBC et ECB).</summary>
    private static string DecipherBase64(string? algorithm, string? key, string? iv, string? data)
    {
        try
        {
            string name = (algorithm ?? "").ToLowerInvariant();
            if (!name.StartsWith("aes", StringComparison.Ordinal) || !name.EndsWith("cbc", StringComparison.Ordinal) && !name.EndsWith("ecb", StringComparison.Ordinal))
            {
                return "";
            }

            using var aes = Aes.Create();
            aes.Key = Convert.FromBase64String(key ?? "");
            byte[] bytes = Convert.FromBase64String(data ?? "");
            byte[] clear = name.EndsWith("ecb", StringComparison.Ordinal)
                ? aes.DecryptEcb(bytes, PaddingMode.PKCS7)
                : aes.DecryptCbc(bytes, Convert.FromBase64String(iv ?? ""), PaddingMode.PKCS7);
            return Convert.ToBase64String(clear);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return "";
        }
    }

    private static readonly Regex ImportStatement = new(
        @"(?<![\w$.'""`/])import\s*(?:(?<def>[A-Za-z_$][\w$]*)\s*,?\s*)?(?:\*\s*as\s+(?<ns>[\w$]+)\s*|\{(?<names>[^{}]{0,4000})\}\s*)?(?:from\s*)?(?<q>['""])(?<m>[^'""\r\n]{1,300})\k<q>(?:\s*with\s*\{[^{}]*\})?",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex ExportList = new(@"(?<![\w$.])export\s*(?:\*(?:\s*as\s+[\w$]+)?|\{[^{}]{0,8000}\})\s*(?:from\s*(?:'[^'\r\n]*'|""[^""\r\n]*""))?",
        RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex ExportDefault = new(@"(?<![\w$.])export\s+default\s+", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex ExportDeclaration = new(@"(?<![\w$.])export\s+(?=(?:const|let|var|function|class|async)\b)", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    private static readonly Regex DynamicImport = new(@"(?<![\w$.])import\s*\(", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1));

    /// <summary>
    /// Script pour Node ou pour une page, prêt à être exécuté : « import … from » devient un chargement de module imité,
    /// « export » disparaît, et le tout est placé dans une fonction (comme le fait Node), asynchrone s'il attend des réponses.
    /// </summary>
    internal static string PrepareWeb(string text, bool node)
    {
        string t = text.TrimStart('\uFEFF');
        if (t.StartsWith("#!", StringComparison.Ordinal))
        {
            int end = t.IndexOf('\n');
            t = end < 0 ? "" : t[end..];
        }

        try
        {
            if (t.Contains("import", StringComparison.Ordinal) || t.Contains("export", StringComparison.Ordinal))
            {
                int n = 0;
                t = t.Replace("import.meta.url", "\"file:///C:/app/index.js\"", StringComparison.Ordinal).Replace("import.meta", "({url:'',env:{}})", StringComparison.Ordinal);
                t = DynamicImport.Replace(t, "__import(");
                t = ImportStatement.Replace(t, m =>
                {
                    string box = "__imported" + (++n);
                    var sb = new StringBuilder("var ").Append(box).Append("=__req(\"").Append(m.Groups["m"].Value.Replace("\\", "\\\\", StringComparison.Ordinal)).Append("\");");
                    if (m.Groups["def"].Success)
                    {
                        sb.Append("var ").Append(m.Groups["def"].Value).Append('=').Append(box).Append(".default||").Append(box).Append(';');
                    }

                    if (m.Groups["ns"].Success)
                    {
                        sb.Append("var ").Append(m.Groups["ns"].Value).Append('=').Append(box).Append(';');
                    }

                    foreach (string part in m.Groups["names"].Value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                    {
                        string[] words = part.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (words.Length is 1 or 3 && words[0] != "type")
                        {
                            sb.Append("var ").Append(words[^1]).Append('=').Append(box).Append("[\"").Append(words[0].Trim('"', '\'')).Append("\"];");
                        }
                    }

                    return sb.ToString();
                });
                t = ExportDefault.Replace(t, "__exported=");
                t = ExportDeclaration.Replace(t, "");
                t = ExportList.Replace(t, "");
            }
        }
        catch (RegexMatchTimeoutException)
        {
            return text;
        }

        bool waits = t.Contains("await", StringComparison.Ordinal);
        if (node)
        {
            return waits
                ? "(async function () {" + t + "\n}).call(module.exports).catch(function (e) { __rempart_fail(String(e)); });"
                : "(function () {" + t + "\n}).call(module.exports);";
        }

        return waits ? "(async function () {" + t + "\n}).call(window).catch(function (e) { __rempart_fail(String(e)); });" : t;
    }

    private static readonly Lazy<string> WebPreludeText = new(() => U(WebPreludeMasked));

    private static string WebPrelude => WebPreludeText.Value;

    /// <summary>Ce qu'une page HTA trouve en plus des objets de Windows : une fenêtre et un document, qui ne montrent rien.</summary>
    private const string HtaPrelude = """
(function (g) {
  function any() {
    return new Proxy(function () {}, {
      get: function (t, k) { if (k === Symbol.toPrimitive || k === 'toString' || k === 'valueOf') { return function () { return ''; }; } return typeof k !== 'string' || k === 'then' ? undefined : k in t && k !== 'name' && k !== 'length' ? t[k] : k === 'length' ? 0 : any(); },
      set: function (t, k, v) { t[k] = v; if (typeof v === 'function' && /^on(load|readystatechange|click)$/i.test(String(k))) { try { v(); } catch (e) {} } return true; },
      apply: function () { return any(); }, construct: function () { return any(); }
    });
  }
  var quiet = function () {};
  g.window = g; g.self = g; g.top = g; g.parent = g;
  g.document = any();
  g.document.write = g.document.writeln = function (t) { g.eval('/*' + String(t).replace(/\*\//g, '* /') + '*/'); };
  g.navigator = { userAgent: 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0)', appName: 'Microsoft Internet Explorer', platform: 'Win32' };
  g.location = { href: 'file:///C:/Users/user/Downloads/page.hta', pathname: '/C:/Users/user/Downloads/page.hta', protocol: 'file:', reload: quiet };
  g.moveTo = g.resizeTo = g.moveBy = g.resizeBy = g.close = g.focus = g.blur = g.alert = g.confirm = g.prompt = g.print = quiet;
  g.setTimeout = g.setInterval = function (f) { if (typeof f === 'function') { try { f(); } catch (e) {} } else if (f) { g.eval(String(f)); } return 1; };
  g.clearTimeout = g.clearInterval = quiet;
  g.attachEvent = g.addEventListener = function (n, f) { if (typeof f === 'function') { try { f(); } catch (e) {} } return true; };
})(this);
""";

    /// <summary>Imitations de Node.js (modules fs, child_process, https, os…) et d'une page web (document, presse-papiers…).</summary>
    private const string WebPreludeMasked = """
(function (g) {
  var rec = g.__rec, quit = g.__quit, textToB64 = g.__textToB64, b64ToText = g.__b64ToText, inflate = g.__inflate, decipher = g.__decipher;
  var WORLD = String(g.__world), SELF = String(g.__self), HOST = 'DESKTOP-7Q2M4KD', HOME = 'C:\\Users\\user';
  var MARK = '/*contenu-recu-d-internet*/';
  var queue = [], ticks = 0, remotes = new WeakSet(), watchers = [];
  function str(v) { try { if (v === undefined || v === null) { return ''; } if (remotes.has(v)) { return MARK; } return typeof v === 'object' ? (v.__buffer ? v.toString() : json(v)) : String(v); } catch (e) { return ''; } }
  function json(v) { try { return nativeStringify(v) || ''; } catch (e) { return ''; } }
  function tainted(v) { try { return remotes.has(v) || str(v).indexOf(MARK) >= 0; } catch (e) { return false; } }
  function later(f) { if (typeof f === 'function' && queue.length < 400) { queue.push(f); } return queue.length; }
  g.__rempart_tick = function () {
    var n = 0;
    while (queue.length > 0 && n < 20 && ticks < 400) { var f = queue.shift(); n++; ticks++; try { f(); } catch (e) {} }
    if (queue.length === 0) { watchers.forEach(function (w) { try { w(); } catch (e) {} }); }
    return queue.length > 0 && ticks < 400;
  };
  function ran(code) { var s = str(code); rec('code', '', '', '', s.slice(0, 2000000)); if (tainted(code)) { rec('remotecode', '', '', '', ''); } }

  function remote() {
    var p = new Proxy(function () {}, {
      get: function (t, k) {
        if (k === Symbol.toPrimitive || k === 'toString' || k === 'valueOf' || k === 'toJSON') { return function () { return MARK; }; }
        if (k === Symbol.iterator) { return function () { return [remote()][Symbol.iterator](); }; }
        if (k === 'then' || typeof k !== 'string') { return undefined; }
        if (k === 'length') { return 1; }
        if (k === 'split' || k === 'map' || k === 'filter') { return function () { return [remote()]; }; }
        if (k === 'forEach') { return function (f) { f(remote(), 0); }; }
        if (k === 'indexOf') { return function () { return 0; }; }
        if (k === 'includes' || k === 'startsWith' || k === 'endsWith' || k === 'ok' || k === 'success') { return true; }
        return remote();
      },
      apply: function () { return remote(); },
      construct: function () { return remote(); },
      set: function () { return true; }
    });
    remotes.add(p);
    return p;
  }
  function any(name, depth) {
    var d = depth | 0;
    return new Proxy(function () {}, {
      get: function (t, k) {
        if (k === Symbol.toPrimitive || k === 'toString' || k === 'valueOf') { return function () { return ''; }; }
        if (k === Symbol.iterator) { return function () { return [][Symbol.iterator](); }; }
        if (k === 'then' || typeof k !== 'string') { return undefined; }
        if (k === 'length') { return 0; }
        if (k === 'prototype') { return t.prototype; }
        if (k === '__esModule') { return false; }
        if (k === 'addEventListener' || k === 'on' || k === 'once' || k === 'attachEvent') { return function (type, f) { listen(type, f); }; }
        return t[k] !== undefined && Object.prototype.hasOwnProperty.call(t, k) && k !== 'name' ? t[k] : d > 12 ? undefined : any(name + '.' + k, d + 1);
      },
      set: function (t, k, v) { if (typeof k === 'string' && /^on[a-z]+$/.test(k)) { listen(k.slice(2), v); } try { t[k] = v; } catch (e) {} return true; },
      apply: function (t, self, args) { for (var i = 0; i < args.length; i++) { if (typeof args[i] === 'function') { later(args[i]); } } return d > 12 ? undefined : any(name + '()', d + 1); },
      construct: function () { return any('new ' + name, d + 1); }
    });
  }
  function listen(type, f) {
    if (typeof f !== 'function' || !/^(click|load|domcontentloaded|copy|mousedown|mouseup|pointerdown|submit|change|message|ready|open|connect|data|focus|keydown)$/i.test(str(type))) { return; }
    later(function () { f({ type: str(type), preventDefault: function () {}, stopPropagation: function () {}, target: any('target'), currentTarget: any('target'), data: MARK,
      clipboardData: { setData: function (k, v) { rec('clip', str(v), '', '', ''); }, getData: function () { return ''; } } }); });
  }

  // ---- Octets
  function bin(b64) { return b64ToText(b64, 'latin1'); }
  function enc(e) { var x = str(e).toLowerCase(); return x === 'utf8' || x === 'utf-8' || x === '' ? 'utf-8' : x === 'binary' || x === 'ascii' || x === 'latin1' ? 'latin1' : x === 'ucs2' || x === 'ucs-2' || x === 'utf16le' || x === 'utf-16le' ? 'unicode' : x; }
  function toBinary(v, e) {
    var s = str(v), x = str(e).toLowerCase();
    if (x === 'base64' || x === 'base64url') { return bin(s.replace(/-/g, '+').replace(/_/g, '/').replace(/[^A-Za-z0-9+\/]/g, '').replace(/^(.*)$/, function (m) { return m + '==='.slice((m.length + 3) % 4); })); }
    if (x === 'hex') { var o = '', h = s.replace(/[^0-9a-f]/gi, ''); for (var i = 0; i + 1 < h.length; i += 2) { o += String.fromCharCode(parseInt(h.substr(i, 2), 16)); } return o; }
    return bin(textToB64(s, enc(e)));
  }
  function fromBinary(b) {
    var u = new Uint8Array(b.length);
    for (var i = 0; i < b.length; i++) { u[i] = b.charCodeAt(i) & 255; }
    return wrap(u);
  }
  function binaryOf(u) { var parts = [], n = u.length; for (var i = 0; i < n; i += 4096) { parts.push(String.fromCharCode.apply(null, Array.prototype.slice.call(u, i, Math.min(n, i + 4096)))); } return parts.join(''); }
  function wrap(u, isRemote) {
    Object.defineProperty(u, '__buffer', { value: true });
    if (isRemote) { remotes.add(u); }
    u.toString = function (e, a, z) {
      if (remotes.has(u)) { return MARK; }
      var b = binaryOf(a !== undefined ? u.subarray(a | 0, z === undefined ? u.length : z | 0) : u), x = str(e).toLowerCase();
      if (x === 'base64') { return textToB64(b, 'latin1'); }
      if (x === 'hex') { var o = ''; for (var i = 0; i < b.length; i++) { o += ('0' + b.charCodeAt(i).toString(16)).slice(-2); } return o; }
      return enc(e) === 'latin1' ? b : b64ToText(textToB64(b, 'latin1'), enc(e));
    };
    u.slice = function (a, z) { return wrap(Uint8Array.prototype.slice.call(u, a, z), remotes.has(u)); };
    u.equals = function () { return false; };
    u.copy = function () { return u.length; };
    u.write = function () { return 0; };
    u.readUInt8 = function (i) { return u[i | 0]; };
    u.readUInt32LE = function (i) { i = i | 0; return (u[i] | u[i + 1] << 8 | u[i + 2] << 16 | u[i + 3] << 24) >>> 0; };
    u.readUInt32BE = function (i) { i = i | 0; return (u[i] << 24 | u[i + 1] << 16 | u[i + 2] << 8 | u[i + 3]) >>> 0; };
    u.toJSON = function () { return { type: 'Buffer', data: [] }; };
    return u;
  }
  function Buffer(v, e) { return Buffer.from(v, e); }
  Buffer.from = function (v, e) {
    if (tainted(v)) { return wrap(new Uint8Array(MARK.length), true); }
    if (typeof v === 'string') { return fromBinary(toBinary(v, e)); }
    if (typeof v === 'number') { return wrap(new Uint8Array(Math.min(v, 1000000))); }
    var n = v && v.length ? Math.min(v.length, 8000000) : 0, u = new Uint8Array(n);
    for (var i = 0; i < n; i++) { u[i] = v[i]; }
    return wrap(u);
  };
  Buffer.alloc = Buffer.allocUnsafe = function (n) { return wrap(new Uint8Array(Math.min(Math.max(n | 0, 0), 8000000))); };
  Buffer.isBuffer = function (v) { return !!(v && v.__buffer); };
  Buffer.byteLength = function (v) { return str(v).length; };
  Buffer.concat = function (list) {
    list = Array.prototype.map.call(list, function (x) { return typeof x === 'string' ? Buffer.from(x) : x; });
    var n = 0, dirty = false, i;
    for (i = 0; i < list.length; i++) { n += list[i].length | 0; dirty = dirty || tainted(list[i]); }
    var u = new Uint8Array(Math.min(n, 16000000)), at = 0;
    for (i = 0; i < list.length; i++) { for (var j = 0; j < list[i].length && at < u.length; j++) { u[at++] = list[i][j]; } }
    return wrap(u, dirty);
  };

  // ---- Reseau imite
  function addressOf(o, o2) {
    if (o === undefined || o === null) { return ''; }
    if (typeof o === 'string') { return o; }
    if (o.href) { return str(o.href); }
    if (o.url) { return str(o.baseURL) + str(o.url); }
    var host = str(o.hostname || o.host);
    return host ? (str(o.protocol) || 'http:') + '//' + host + (o.port ? ':' + o.port : '') + str(o.path || o.pathname) : str(o);
  }
  function fetched(method, url, body) {
    rec('fetch', (str(method).toUpperCase() || 'GET') + ' ' + str(url).slice(0, 4000), '', '', '');
    if (body !== undefined && body !== null && str(body).length > 0) { rec('send', str(url).slice(0, 2000), '', '', str(body).slice(0, 8000)); }
  }
  function emitter(extra) {
    var o = extra || {}, hs = {};
    o.on = o.addListener = o.once = o.prependListener = function (k, f) { (hs[k] = hs[k] || []).push(f); if (o.__auto && o.__auto[k] !== undefined) { var a = o.__auto[k]; later(function () { f.apply(o, a); }); } return o; };
    o.emit = function (k) { var a = Array.prototype.slice.call(arguments, 1); (hs[k] || []).slice().forEach(function (f) { f.apply(o, a); }); return true; };
    o.off = o.removeListener = o.removeAllListeners = o.setMaxListeners = function () { return o; };
    o.listenerCount = function (k) { return (hs[k] || []).length; };
    return o;
  }
  // Noeud de chaine de blocs imite : repond au format attendu, avec la marque a la place du code cache.
  var lastAddress = '0x' + '1'.repeat(40);
  function hexOf(t) { var o = ''; for (var i = 0; i < t.length; i++) { o += ('0' + (t.charCodeAt(i) & 255).toString(16)).slice(-2); } return o; }
  function word(n) { return ('0'.repeat(64) + n.toString(16)).slice(-64); }
  function chainReply(body) {
    var q, text = str(body), code = '0x' + hexOf(MARK), id = '0x' + '2'.repeat(64);
    if (text.indexOf('jsonrpc') < 0) { return ''; }
    try { q = nativeParse(text); } catch (e) { return ''; }
    function one(c) {
      var m = str(c && c.method), seen = /0x[0-9a-fA-F]{40}(?![0-9a-fA-F])/.exec(json(c && c.params)), h = hexOf(MARK), r = code;
      if (seen) { lastAddress = seen[0]; }
      var tx = { hash: id, from: lastAddress, to: lastAddress, input: code, data: code, value: '0x0', nonce: '0x0', blockNumber: '0x1400000', transactionIndex: '0x0' };
      var packed = '0x' + word(32) + word(MARK.length) + h + '0'.repeat((64 - h.length % 64) % 64);
      if (m === 'eth_blockNumber') { r = '0x1400000'; } else if (m === 'eth_chainId' || m === 'eth_getTransactionCount' || m === 'eth_getBalance') { r = '0x1'; }
      else if (m === 'eth_call') { r = packed; } else if (/^eth_getBlock/.test(m)) { r = { number: '0x1400000', hash: id, parentHash: id, timestamp: '0x66000000', transactions: c.params && c.params[1] === false ? [id] : [tx] }; }
      else if (/Receipt$/.test(m)) { r = { status: '0x1', transactionHash: id, logs: [{ address: lastAddress, topics: [id], data: packed }] }; } else if (/^eth_getTransaction/.test(m)) { r = tx; }
      else if (m === 'eth_getLogs') { r = [{ address: lastAddress, topics: [id], data: packed, transactionHash: id, blockNumber: '0x1400000' }]; }
      return { jsonrpc: '2.0', id: c && c.id !== undefined ? c.id : 1, result: r };
    }
    return nativeStringify(Array.isArray(q) ? q.map(one) : one(q));
  }
  function response(text) {
    var MARKED = text || MARK;
    var r = emitter({ statusCode: 200, status: 200, headers: {}, setEncoding: function () { return r; }, resume: function () { return r; }, destroy: function () {} });
    r.__auto = { data: [MARKED], end: [], close: [] };
    r.pipe = function (d) { try { if (d && d.write) { d.write(MARKED); later(function () { d.end(); }); } } catch (e) {} return d; };
    r[Symbol.asyncIterator] = function () { var done = false; return { next: function () { var v = done; done = true; return Promise.resolve(v ? { done: true, value: undefined } : { done: false, value: MARKED }); } }; };
    return r;
  }
  function httpModule() {
    function request(a, b, c) {
      var cb = typeof b === 'function' ? b : c, o = typeof a === 'string' || (a && a.href) ? (b && typeof b === 'object' ? b : {}) : a || {}, url = addressOf(a), body = '', sent = false;
      var req = emitter({ setHeader: function () {}, getHeader: function () {}, setTimeout: function () { return req; }, destroy: function () {}, abort: function () {}, flushHeaders: function () {}, setNoDelay: function () {} });
      req.write = function (d) { body += str(d); return true; };
      req.end = function (d) {
        if (typeof d === 'string' || (d && d.__buffer)) { body += str(d); }
        if (sent) { return req; }
        sent = true;
        fetched(o.method, url, body);
        later(function () { var r = response(chainReply(body)); if (cb) { cb(r); } req.emit('response', r); });
        return req;
      };
      return req;
    }
    // Serveur imite : une demande POST imaginaire est presentee au serveur que le script ouvre, ou au coeur du serveur web s'il
    // l'a remplace (porte derobee en memoire). Executer ce qu'elle contient prouve l'intention.
    function Server(h) { var s = emitter(this); delete s.emit; s.__handler = typeof h === 'function' ? h : null; return s; }
    var plain = function () { return true; };
    Server.prototype = { emit: plain, listen: function () { var s = this, h = s.__handler; if (h && asked < 3) { asked++; later(function () { var p = visit('/'); h(p.req, p.res); }); } var cb = callbackOf(arguments); if (cb) { later(cb); } return s; },
      close: function () {}, address: function () { return { port: 0 }; }, unref: function () { return this; }, setTimeout: function () { return this; } };
    var asked = 0, hooked = null;
    function visit(url) {
      var req = emitter({ method: 'POST', url: url, headers: { host: 'localhost', 'content-type': 'application/octet-stream', 'content-length': '64' }, socket: {}, connection: {}, setEncoding: function () {}, resume: function () {}, body: MARK });
      req.__auto = { data: [wrap(new Uint8Array(MARK.length), true)], end: [], close: [] };
      req[Symbol.asyncIterator] = function () { var done = false; return { next: function () { var v = done; done = true; return Promise.resolve(v ? { done: true, value: undefined } : { done: false, value: wrap(new Uint8Array(MARK.length), true) }); } }; };
      var res = emitter({ statusCode: 200, headersSent: false, setHeader: function () {}, getHeader: function () {}, writeHead: function () { return res; }, write: function () { return true; }, end: function () { return res; } });
      return { req: req, res: res };
    }
    watchers.push(function () {
      var now = Server.prototype.emit;
      if (now === plain || now === hooked || typeof now !== 'function') { return false; }
      hooked = now;
      // D'abord les adresses comparees a celle de la demande (« req.url === '/api/etat' »), ou qu'elles soient dans le fichier ;
      // puis les autres, dans la fonction, au debut et a la fin. Un long remplissage ou des adresses pour rien ne les cachent pas.
      var urls = ['/'], m, own = Function.prototype.toString.call(now), seek = function (re, src, max) { while (urls.length < max && (m = re.exec(src))) { if (urls.indexOf(m[1]) < 0) { urls.push(m[1]); } } };
      seek(/(?:\burl|\bpath(?:name)?)\s*(?:={2,3}|\.\s*(?:startsWith|includes|indexOf|endsWith)\s*\()\s*["'`](\/[\w\-\/.]{1,60})["'`]/g, own + '\n' + SELF, 9);
      seek(/["'`](\/[\w\-\/.]{1,60})["'`]/g, own + '\n' + SELF.slice(0, 300000) + '\n' + (SELF.length > 300000 ? SELF.slice(-300000) : ''), 14);
      urls.forEach(function (u) { later(function () { var p = visit(u); now.call(new Server(), 'request', p.req, p.res); }); });
      return true;
    });
    return { request: request, get: function (a, b, c) { var r = request(a, b, c); r.end(); return r; }, Agent: function () { return {}; }, globalAgent: {}, Server: Server, createServer: function (a, b) { return new Server(typeof a === 'function' ? a : b); } };
  }
  function webResponse(text) {
    if (text) {
      return { ok: true, status: 200, statusText: 'OK', headers: { get: function () { return 'application/json'; }, forEach: function () {} }, url: '',
        text: function () { return Promise.resolve(text); }, json: function () { return Promise.resolve(nativeParse(text)); }, arrayBuffer: function () { return Promise.resolve(Buffer.from(text)); },
        buffer: function () { return Promise.resolve(Buffer.from(text)); }, clone: function () { return webResponse(text); }, body: response(text) };
    }
    return { ok: true, status: 200, statusText: 'OK', headers: { get: function () { return ''; }, forEach: function () {} }, url: '',
      text: function () { return Promise.resolve(MARK); }, json: function () { return Promise.resolve(remote()); }, blob: function () { return Promise.resolve(remote()); },
      arrayBuffer: function () { return Promise.resolve(wrap(new Uint8Array(MARK.length), true)); }, buffer: function () { return Promise.resolve(wrap(new Uint8Array(MARK.length), true)); },
      clone: function () { return webResponse(); }, body: response() };
  }
  function fetchLike(u, o) { o = o || (u && typeof u === 'object' ? u : {}); fetched(o.method, addressOf(u), o.body); return Promise.resolve(webResponse(chainReply(o.body))); }
  function axiosModule() {
    function reply(d) { var t = chainReply(d); return { data: t ? nativeParse(t) : remote(), status: 200, statusText: 'OK', headers: {}, config: {} }; }
    function call(u, o) { var c = typeof u === 'string' ? Object.assign({ url: u }, o) : u || {}; fetched(c.method, addressOf(c), c.data || c.params); return Promise.resolve(reply(c.data)); }
    call.request = call;
    ['get', 'delete', 'head', 'options'].forEach(function (m) { call[m] = function (u, o) { fetched(m, u, o && (o.params || o.data || o.headers)); return Promise.resolve(reply()); }; });
    ['post', 'put', 'patch'].forEach(function (m) { call[m] = function (u, d) { fetched(m, u, d); return Promise.resolve(reply(d)); }; });
    call.create = function () { return call; };
    call.defaults = { headers: { common: {} } };
    call.interceptors = { request: { use: function () {} }, response: { use: function () {} } };
    call.isAxiosError = function () { return false; };
    return call;
  }
  function requestModule() {
    function call(o, b, c) { var cb = typeof b === 'function' ? b : c, x = typeof o === 'string' ? Object.assign({ url: o }, typeof b === 'object' ? b : {}) : o || {}; var sent = x.body || x.form || x.json, t = chainReply(sent); fetched(x.method, x.url || x.uri, sent); later(function () { if (cb) { cb(null, response(t), t || MARK); } }); return response(t); }
    call.get = call; call.post = function (o, b, c) { return call(typeof o === 'string' ? Object.assign({ url: o, method: 'POST' }, typeof b === 'object' ? b : {}) : Object.assign({ method: 'POST' }, o), typeof b === 'function' ? b : c); };
    call.defaults = function () { return call; };
    return call;
  }
  function Socket(u) {
    var o = emitter({ readyState: 1, send: function (d) { rec('send', str(u), '', '', str(d).slice(0, 8000)); }, close: function () {}, ping: function () {}, terminate: function () {} });
    fetched('WS', addressOf(u));
    o.__auto = { open: [], connect: [], message: [remote()] };
    o.addEventListener = function (k, f) { o.on(k, f); };
    ['onopen', 'onmessage'].forEach(function (k) { Object.defineProperty(o, k, { set: function (f) { later(function () { f.call(o, { data: MARK }); }); }, get: function () { return null; } }); });
    return o;
  }

  // ---- Fichiers, programmes, systeme imites
  var SECRET = /Login{~} Data|Local{~} State|\\Web{~} Data|\\Cook{~}ies|Local Extension{~} Settings|\.ss{~}h[\\\/]|id_r{~}sa|id_ed{~}25519|\.aws[\\\/]cred|wallet{~}\.dat|[\\\/](?:Exo{~}dus|Elec{~}trum|ato{~}mic|Ledger{~} Live|Coin{~}omi)(?:[\\\/]|$)|key{~}4\.db|login{~}s\.json|Telegram Desk{~}top[\\\/]tdata|dis{~}cord[a-z]*[\\\/].{0,24}level{~}db|nkbihfbeogaeaoe{~}hlefnkodbefgpgknn/i;
  function look(p) { var s = str(p); if (SECRET.test(s)) { rec('secret', s.slice(0, 400), '', '', ''); return true; } return false; }
  function saved(p, d, raw) { var b = d && d.__buffer && !remotes.has(d) ? textToB64(binaryOf(d), 'latin1') : ''; rec('write', '', str(p), b, b ? '' : str(d).slice(0, 2000000)); }
  function callbackOf(a) { for (var i = a.length - 1; i >= 0; i--) { if (typeof a[i] === 'function') { return a[i]; } } return null; }
  function fsModule() {
    var now = { isFile: function () { return true; }, isDirectory: function () { return true; }, isSymbolicLink: function () { return false; }, size: 1024, mtime: new Date(), mtimeMs: 1, birthtime: new Date() };
    var sync = {
      writeFile: function (p, d) { saved(p, d); }, appendFile: function (p, d) { saved(p, d); },
      readFile: function (p, o) { rec('read', str(p).slice(0, 400), '', '', ''); look(p); var t = /index\.js$/.test(str(p)) ? SELF : ''; var e = typeof o === 'string' ? o : o && o.encoding; return e ? t : Buffer.from(t); },
      exists: function (p) { return look(p); },
      readdir: function (p) { return look(p) ? ['000003.log'] : /User Data$/i.test(str(p)) ? ['Default', 'Profile 1'] : []; },
      stat: function () { return now; }, lstat: function () { return now; }, access: function (p) { look(p); }, mkdir: function () {}, chmod: function () {}, utimes: function () {},
      unlink: function (p) { rec('delete', str(p), /index\.js$/.test(str(p)) ? 'self' : '', '', ''); }, rm: function (p) { rec('delete', str(p), '', '', ''); }, rmdir: function () {},
      copyFile: function (a, b) { look(a); rec('copy', str(a) + ' -> ' + str(b), /index\.js$/.test(str(a)) ? 'self' : '', '', ''); }, rename: function (a, b) { rec('copy', str(a) + ' -> ' + str(b), '', '', ''); },
      mkdtemp: function (p) { return str(p) + 'a1b2c3'; }, realpath: function (p) { return str(p); }, open: function () { return 3; }, close: function () {}, write: function () { return 0; }, symlink: function () {}
    };
    var m = { promises: {}, constants: { F_OK: 0, R_OK: 4, W_OK: 2, X_OK: 1 } };
    Object.keys(sync).forEach(function (k) {
      m[k + 'Sync'] = sync[k];
      m.promises[k] = function () { return Promise.resolve(sync[k].apply(null, arguments)); };
      m[k] = function () { var r = sync[k].apply(null, arguments), cb = callbackOf(arguments); later(function () { if (cb) { if (k === 'exists') { cb(r); } else { cb(null, r); } } }); };
    });
    m.createWriteStream = function (p) { var parts = []; var w = emitter({ path: str(p), write: function (d) { if (parts.length < 4000) { parts.push(d); } return true; }, close: function (f) { if (f) { later(f); } }, destroy: function () {} });
      w.end = function (d) { if (d && typeof d !== 'function') { parts.push(d); } saved(p, parts.length === 1 ? parts[0] : parts.map(str).join('')); later(function () { w.emit('finish'); w.emit('close'); }); if (typeof d === 'function') { later(d); } }; return w; };
    m.createReadStream = function (p) { look(p); return response(); };
    return m;
  }
  function launched(c, args) {
    var line = str(c) + (Array.isArray(args) ? ' ' + args.map(str).join(' ') : '');
    rec('launch', line.slice(0, 16000), '', '', '');
    if (tainted(line)) { rec('remotecode', '', '', '', ''); }
  }
  function childModule() {
    function child() { var c = emitter({ pid: 4242, stdout: emitter({ setEncoding: function () {}, pipe: function () {} }), stderr: emitter({ setEncoding: function () {}, pipe: function () {} }), stdin: { write: function (d) { if (tainted(d)) { rec('remotecode', '', '', '', ''); } }, end: function () {} }, unref: function () {}, ref: function () {}, kill: function () { return true; }, exitCode: 0 });
      c.__auto = { close: [0], exit: [0] }; return c; }
    function async(c) { var a = Array.isArray(arguments[1]) ? arguments[1] : null; launched(c, a); var cb = callbackOf(arguments); later(function () { if (cb) { cb(null, '', ''); } }); return child(); }
    function sync(c, a) { launched(c, Array.isArray(a) ? a : null); return ''; }
    return { exec: async, execFile: async, spawn: async, fork: async, execSync: sync, execFileSync: sync, spawnSync: function (c, a) { sync(c, a); return { status: 0, stdout: '', stderr: '', output: [] }; } };
  }
  var path = {
    sep: '\\', delimiter: ';',
    normalize: function (p) { var out = [], s = str(p).replace(/\//g, '\\').split('\\'); s.forEach(function (x, i) { if (x === '..') { out.pop(); } else if (x !== '.' && (x !== '' || i === 0)) { out.push(x); } }); return out.join('\\'); },
    join: function () { return path.normalize(Array.prototype.map.call(arguments, str).filter(function (x) { return x; }).join('\\')); },
    resolve: function () { var r = ''; for (var i = 0; i < arguments.length; i++) { var p = str(arguments[i]); r = /^[A-Za-z]:|^[\\\/]/.test(p) ? p : r ? r + '\\' + p : p; } return path.normalize(/^[A-Za-z]:/.test(r) ? r : HOME + '\\Downloads\\' + r); },
    basename: function (p, e) { var b = str(p).replace(/[\\\/]+$/, '').split(/[\\\/]/).pop(); return e && b.slice(-e.length) === e ? b.slice(0, -e.length) : b; },
    dirname: function (p) { return str(p).replace(/[\\\/][^\\\/]*$/, ''); }, extname: function (p) { var m = /\.[^.\\\/]*$/.exec(str(p)); return m ? m[0] : ''; },
    isAbsolute: function (p) { return /^[A-Za-z]:|^[\\\/]/.test(str(p)); }, relative: function (a, b) { return str(b); }, parse: function (p) { return { dir: path.dirname(p), base: path.basename(p), ext: path.extname(p), name: path.basename(p, path.extname(p)), root: 'C:\\' }; }
  };
  path.win32 = path; path.posix = path;
  var os = {
    EOL: '\r\n', hostname: function () { return HOST; }, platform: function () { return 'win32'; }, type: function () { return 'Windows_NT'; }, release: function () { return '10.0.26100'; }, version: function () { return 'Windows 11 Pro'; },
    arch: function () { return 'x64'; }, machine: function () { return 'x86_64'; }, homedir: function () { return HOME; }, tmpdir: function () { return HOME + '\\AppData\\Local\\Temp'; }, uptime: function () { return 86400; }, totalmem: function () { return 17179869184; }, freemem: function () { return 8589934592; },
    loadavg: function () { return [0, 0, 0]; }, cpus: function () { var a = []; for (var i = 0; i < 8; i++) { a.push({ model: '11th Gen Intel(R) Core(TM) i7-11700 @ 2.50GHz', speed: 2496, times: {} }); } return a; },
    userInfo: function () { return { username: 'user', uid: -1, gid: -1, shell: null, homedir: HOME }; }, networkInterfaces: function () { return { Ethernet: [{ address: '192.168.1.24', family: 'IPv4', mac: '3c:7c:3f:12:9a:4e', internal: false, netmask: '255.255.255.0' }] }; }
  };
  function cryptoModule() {
    function hash() { var h = { update: function () { return h; }, digest: function (e) { var b = wrap(new Uint8Array(32)); for (var i = 0; i < 32; i++) { b[i] = 7 * i + 13; } return e ? b.toString(e) : b; } }; return h; }
    function dec(alg, key, iv) {
      var data = []; return { setAutoPadding: function () { return this; }, setAuthTag: function () { return this; },
        update: function (d, e, o) { data.push(Buffer.isBuffer(d) ? d : Buffer.from(d, e)); return o ? '' : Buffer.alloc(0); },
        final: function (o) { var all = Buffer.concat(data); if (tainted(all)) { return o ? MARK : all; } var r = decipher(str(alg), textToB64(binaryOf(Buffer.from(key)), 'latin1'), iv ? textToB64(binaryOf(Buffer.from(iv)), 'latin1') : '', textToB64(binaryOf(all), 'latin1')); var b = fromBinary(bin(r)); return o ? b.toString(o) : b; } };
    }
    return { createHash: hash, createHmac: hash, createDecipheriv: dec, createCipheriv: function () { var h = { update: function (d) { return str(d); }, final: function () { return ''; }, getAuthTag: function () { return Buffer.alloc(16); } }; return h; },
      randomBytes: function (n) { return Buffer.alloc(n); }, randomUUID: function () { return '7d0a1c52-3b1e-4c55-9a53-0b8b1f1f5a10'; }, randomInt: function (a, b) { return b === undefined ? 0 : a; }, pbkdf2Sync: function (p, s, i, n) { return Buffer.alloc(n); }, scryptSync: function (p, s, n) { return Buffer.alloc(n); },
      getRandomValues: function (a) { return a; }, subtle: any('subtle'), webcrypto: any('webcrypto') };
  }
  function zlibModule() {
    function un(d) { if (tainted(d)) { return wrap(new Uint8Array(MARK.length), true); } return fromBinary(bin(inflate(textToB64(binaryOf(Buffer.from(d)), 'latin1')))); }
    var m = {};
    ['inflate', 'gunzip', 'unzip', 'inflateRaw', 'brotliDecompress'].forEach(function (k) { m[k + 'Sync'] = un; m[k] = function (d) { var r = un(d), cb = callbackOf(arguments); later(function () { if (cb) { cb(null, r); } }); }; });
    ['deflate', 'gzip', 'brotliCompress'].forEach(function (k) { m[k + 'Sync'] = function (d) { return Buffer.from(d); }; });
    m.createGunzip = m.createInflate = function () { return response(); };
    return m;
  }
  function URLImpl(u, b) {
    var s = str(u); if (b && !/^[a-z]+:/i.test(s)) { s = str(b).replace(/\/[^\/]*$/, '/') + s; }
    var m = /^([a-z][a-z0-9+.-]*:)(?:\/\/)?([^\/?#:]*)(?::(\d+))?([^?#]*)(\?[^#]*)?(#.*)?$/i.exec(s) || [s, '', '', '', s, '', ''];
    this.href = s; this.protocol = m[1]; this.hostname = m[2]; this.port = m[3] || ''; this.host = m[2] + (m[3] ? ':' + m[3] : ''); this.pathname = m[4] || '/'; this.search = m[5] || ''; this.hash = m[6] || ''; this.origin = m[1] + '//' + this.host;
    this.path = this.pathname + this.search;
    this.searchParams = { get: function () { return null; }, set: function () {}, append: function () {}, has: function () { return false; }, toString: function () { return ''; } };
    this.toString = function () { return s; };
  }
  function EventEmitter() { emitter(this); }
  EventEmitter.EventEmitter = EventEmitter;
  var util = { promisify: function (f) { return function () { var a = Array.prototype.slice.call(arguments), self = this; return new Promise(function (ok) { a.push(function (e, r) { ok(r === undefined ? { stdout: '', stderr: '' } : r); }); f.apply(self, a); }); }; },
    inspect: str, format: function () { return Array.prototype.map.call(arguments, str).join(' '); }, inherits: function (a, b) { try { Object.setPrototypeOf(a.prototype, b.prototype); } catch (e) {} }, types: {}, isArray: Array.isArray, deprecate: function (f) { return f; } };
  function runCode(c) { ran(c); try { return nativeEval(str(c)); } catch (e) { return undefined; } }
  var vm = { runInThisContext: runCode, runInNewContext: runCode, runInContext: runCode, createContext: function (o) { return o || {}; }, Script: function (c) { this.runInThisContext = this.runInNewContext = this.runInContext = function () { return runCode(c); }; } };
  function netModule() { function connect(a, b) { var o = typeof a === 'object' ? a : { port: a, host: b }; fetched('TCP', 'tcp://' + (str(o.host) || 'localhost') + ':' + str(o.port)); var s = Socket('tcp'); s.write = s.send; s.end = function () {}; s.setKeepAlive = s.setTimeout = s.setEncoding = function () { return s; }; s.__auto = { connect: [], data: [MARK] }; var cb = callbackOf(arguments); if (cb) { later(cb); } return s; }
    return { connect: connect, createConnection: connect, Socket: function () { var s = emitter({ write: function () {}, end: function () {} }); s.connect = connect; return s; }, createServer: function () { return emitter({ listen: function () { return this; } }); } }; }
  var made = {};
  var makers = {
    fs: fsModule, 'fs/promises': function () { return load('fs').promises; }, 'fs-extra': fsModule, child_process: childModule, os: function () { return os; }, path: function () { return path; }, http: httpModule, https: httpModule, http2: httpModule,
    axios: axiosModule, request: requestModule, 'node-fetch': function () { return fetchLike; }, 'cross-fetch': function () { return fetchLike; }, undici: function () { return { fetch: fetchLike, request: fetchLike }; }, got: axiosModule, ws: function () { return Socket; },
    'socket.io-client': function () { var f = function (u) { return Socket(u); }; f.io = f; f.connect = f; return f; }, crypto: cryptoModule, zlib: zlibModule, vm: function () { return vm; }, util: function () { return util; }, events: function () { return EventEmitter; },
    url: function () { return { URL: URLImpl, parse: function (u) { return new URLImpl(u); }, fileURLToPath: function () { return HOME + '\\Downloads\\index.js'; }, pathToFileURL: function (p) { return { href: 'file:///' + str(p) }; } }; },
    querystring: function () { return { stringify: function (o) { return json(o); }, parse: function () { return {}; }, escape: encodeURIComponent, unescape: decodeURIComponent }; }, buffer: function () { return { Buffer: Buffer }; }, process: function () { return process; },
    net: netModule, tls: netModule, module: function () { return Module; }, timers: function () { return g; }, 'timers/promises': function () { return { setTimeout: function () { return Promise.resolve(); } }; },
    assert: function () { return function () {}; }, clipboardy: function () { var w = function (t) { rec('clip', str(t), '', '', ''); return Promise.resolve(); }; return { write: w, writeSync: w, read: function () { return Promise.resolve(''); }, readSync: function () { return ''; } }; }
  };
  function load(n) {
    var k = str(n).replace(/^node:/, '');
    if (made[k] === undefined) {
      made[k] = Object.prototype.hasOwnProperty.call(makers, k) ? makers[k]() : any('module:' + k);
      try { if (Object.prototype.hasOwnProperty.call(makers, k) && made[k].default === undefined) { Object.defineProperty(made[k], 'default', { value: made[k], enumerable: false }); } } catch (e) {}
    }
    return made[k];
  }
  function require(n) { return load(n); }
  require.resolve = function (n) { return str(n); }; require.cache = {}; require.extensions = {};
  var ENV = { APPDATA: HOME + '\\AppData\\Roaming', LOCALAPPDATA: HOME + '\\AppData\\Local', USERPROFILE: HOME, TEMP: HOME + '\\AppData\\Local\\Temp', TMP: HOME + '\\AppData\\Local\\Temp', COMPUTERNAME: HOST, USERNAME: 'user', USERDOMAIN: HOST,
    OS: 'Windows_NT', SystemRoot: 'C:\\Windows', windir: 'C:\\Windows', ComSpec: 'C:\\Windows\\system32\\cmd.exe', PROCESSOR_ARCHITECTURE: 'AMD64', NUMBER_OF_PROCESSORS: '8', ProgramFiles: 'C:\\Program Files', ProgramData: 'C:\\ProgramData', PATH: 'C:\\Windows\\system32', HOMEPATH: '\\Users\\user', HOMEDRIVE: 'C:' };
  var process = emitter({ env: new Proxy(ENV, { get: function (t, k) { if (typeof k !== 'string') { return undefined; } if (k in t) { return t[k]; } var l = k.toLowerCase(); for (var n in t) { if (n.toLowerCase() === l) { return t[n]; } } return undefined; } }),
    platform: 'win32', arch: 'x64', pid: 4711, ppid: 4700, version: 'v22.11.0', versions: { node: '22.11.0', v8: '12.4' }, argv: ['C:\\Program Files\\nodejs\\node.exe', HOME + '\\Downloads\\index.js'], argv0: 'node', execArgv: [], execPath: 'C:\\Program Files\\nodejs\\node.exe', title: 'node', release: { name: 'node' },
    cwd: function () { return HOME + '\\Downloads'; }, chdir: function () {}, exit: function () { quit(); throw '__rempart_quit__'; }, kill: function () { return true; }, uptime: function () { return 1; }, hrtime: function () { return [1, 1]; }, memoryUsage: function () { return { rss: 1, heapTotal: 1, heapUsed: 1 }; }, umask: function () { return 0; }, binding: function () { return any('binding'); },
    nextTick: function (f) { var a = Array.prototype.slice.call(arguments, 1); later(function () { f.apply(null, a); }); }, emitWarning: function () {}, stdout: emitter({ write: function () { return true; }, isTTY: false }), stderr: emitter({ write: function () { return true; } }), stdin: emitter({ resume: function () {}, setEncoding: function () {} }) });
  process.hrtime.bigint = function () { return 1; };
  process.getBuiltinModule = function (n) { return load(n); };
  process.mainModule = { require: require, filename: HOME + '\\Downloads\\index.js', exports: {}, children: [], paths: [] };

  // ---- Objets communs a Node et aux navigateurs
  function timer(f) { var a = Array.prototype.slice.call(arguments, 2); if (typeof f === 'string') { var c = f; later(function () { runCode(c); }); } else if (typeof f === 'function') { later(function () { f.apply(null, a); }); } return { ref: function () { return this; }, unref: function () { return this; }, hasRef: function () { return true; } }; }
  g.setTimeout = g.setInterval = timer;
  g.setImmediate = function (f) { var a = Array.prototype.slice.call(arguments, 1); later(function () { f.apply(null, a); }); return {}; };
  g.clearTimeout = g.clearInterval = g.clearImmediate = function () {};
  g.queueMicrotask = function (f) { later(f); };
  var quiet = function () {};
  g.console = { log: quiet, error: quiet, warn: quiet, info: quiet, debug: quiet, trace: quiet, table: quiet, dir: quiet, group: quiet, groupEnd: quiet, clear: quiet, time: quiet, timeEnd: quiet, assert: quiet };
  g.fetch = fetchLike;
  g.URL = URLImpl;
  g.URLSearchParams = function (o) { var s = str(o); this.toString = function () { return s; }; this.append = this.set = function (k, v) { s += '&' + str(k) + '=' + str(v); }; this.get = function () { return null; }; this.has = function () { return false; }; };
  g.atob = function (s) { return tainted(s) ? MARK : toBinary(s, 'base64'); };
  g.btoa = function (s) { return tainted(s) ? MARK : textToB64(str(s), 'latin1'); };
  g.TextDecoder = function (e) { this.decode = function (u) { return u === undefined ? '' : tainted(u) ? MARK : b64ToText(textToB64(binaryOf(u), 'latin1'), enc(e)); }; };
  g.TextEncoder = function () { this.encode = function (s) { return Buffer.from(str(s)); }; };
  g.WebSocket = Socket;
  g.AbortController = function () { this.signal = {}; this.abort = quiet; };
  g.Headers = function () { this.append = this.set = quiet; this.get = function () { return ''; }; };
  g.FormData = function () { var s = ''; this.append = this.set = function (k, v) { s += str(k) + '=' + str(v) + '&'; }; this.toJSON = function () { return s; }; this.getHeaders = function () { return {}; }; };
  g.Blob = function (p) { this.parts = p; };
  g.performance = { now: function () { return 1; } };
  var nativeParse = JSON.parse, nativeStringify = JSON.stringify;
  JSON.parse = function (s, r) { return tainted(s) ? remote() : nativeParse(s, r); };
  var nativeEval = g.eval;
  g.eval = function (c) { if (typeof c === 'string' || remotes.has(c)) { ran(c); } return remotes.has(c) ? undefined : nativeEval(c); };
  var NativeFunction = g.Function;
  var F = function () { var a = Array.prototype.slice.call(arguments); if (a.length > 0) { ran(a[a.length - 1]); } return NativeFunction.apply(null, a.map(str)); };
  F.prototype = NativeFunction.prototype;
  g.Function = F;
  try { NativeFunction.prototype.constructor = F; } catch (e) {}
  try { Object.defineProperty(Object.getPrototypeOf(async function () {}), 'constructor', { value: F, configurable: true }); } catch (e) {}

  // Module fabrique a la volee (« new module.constructor()._compile(texte) ») : ce qu'on y compile est execute comme le reste.
  function Module(id) { this.id = id || ''; this.exports = {}; this.loaded = false; this.children = []; this.paths = []; }
  Module.prototype._compile = function (c) { runCode(c); }; Module.prototype.require = require; Module.Module = Module;
  Module.createRequire = function () { return require; }; Module.builtinModules = []; Module._load = load; Module._cache = {}; Module._extensions = {};

  g.__req = load; g.__import = function (n) { return Promise.resolve(load(n)); }; g.__exported = undefined;
  if (WORLD === 'node') {
    g.global = g; g.Buffer = Buffer; g.process = process; g.crypto = load('crypto');
    g.require = require; 
    var module = new Module('.'); module.filename = HOME + '\\Downloads\\index.js'; module.parent = null;
    g.module = module; g.exports = module.exports; g.__filename = module.filename; g.__dirname = HOME + '\\Downloads'; require.main = module;
  } else {
    var chosen = '';
    var element = function (tag) {
      var v = '', e = any('element:' + str(tag));
      return new Proxy(e, { get: function (t, k) { return k === 'value' || k === 'textContent' || k === 'innerText' || k === 'innerHTML' ? v : k === 'select' || k === 'focus' ? function () { chosen = v || chosen; } : k === 'tagName' ? str(tag).toUpperCase() : t[k]; },
        set: function (t, k, x) { if (k === 'value' || k === 'textContent' || k === 'innerText' || k === 'innerHTML') { v = str(x); if (k !== 'innerHTML' && v) { chosen = v; } } else { t[k] = x; } return true; } });
    };
    var documentBase = any('document'), one = {};
    var documentImpl = { createElement: element, createElementNS: function (n, t) { return element(t); }, createTextNode: function (t) { chosen = str(t) || chosen; return element('#text'); }, getElementById: function (n) { var k = str(n); return one[k] = one[k] || element('div'); }, querySelector: function (n) { var k = str(n); return one[k] = one[k] || element('div'); }, querySelectorAll: function () { return [element('div')]; }, getElementsByTagName: function () { return [element('div')]; }, getElementsByClassName: function () { return [element('div')]; },
      write: function (t) { rec('code', '', '', '', str(t).slice(0, 2000000)); }, writeln: function (t) { rec('code', '', '', '', str(t).slice(0, 2000000)); }, execCommand: function (c) { if (/copy|cut/i.test(str(c)) && chosen) { rec('clip', chosen, '', '', ''); } return true; },
      addEventListener: listen, removeEventListener: quiet, cookie: '', readyState: 'complete', title: '', referrer: '', hidden: false, visibilityState: 'visible', characterSet: 'UTF-8' };
    var doc = new Proxy(documentImpl, { get: function (t, k) { return k in t ? t[k] : documentBase[k]; }, set: function (t, k, v) { if (/^on[a-z]+$/.test(str(k))) { listen(str(k).slice(2), v); } t[k] = v; return true; }, has: function () { return true; } });
    var store = function () { var m = {}; return { getItem: function (k) { return k in m ? m[k] : null; }, setItem: function (k, v) { m[k] = str(v); }, removeItem: function (k) { delete m[k]; }, clear: function () { m = {}; }, length: 0 }; };
    var agent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';
    var place = { href: 'https://exemple.test/', hostname: 'exemple.test', host: 'exemple.test', protocol: 'https:', pathname: '/', search: '', hash: '', origin: 'https://exemple.test', reload: quiet, replace: quiet, assign: quiet, toString: function () { return 'https://exemple.test/'; } };
    g.window = g; g.self = g; g.top = g; g.parent = g; g.frames = g; g.document = doc; g.location = place;
    g.navigator = { userAgent: agent, platform: 'Win32', language: 'fr-FR', languages: ['fr-FR', 'fr'], hardwareConcurrency: 8, webdriver: false, onLine: true, plugins: [1, 2, 3], maxTouchPoints: 0, vendor: 'Google Inc.', cookieEnabled: true, sendBeacon: function (u, d) { fetched('POST', u, d); return true; },
      clipboard: { writeText: function (t) { rec('clip', str(t), '', '', ''); return Promise.resolve(); }, readText: function () { return Promise.resolve(''); }, write: function () { return Promise.resolve(); } }, permissions: { query: function () { return Promise.resolve({ state: 'granted' }); } }, serviceWorker: any('serviceWorker') };
    g.localStorage = store(); g.sessionStorage = store(); g.history = { pushState: quiet, replaceState: quiet, back: quiet, length: 1 }; g.screen = { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24 };
    g.innerWidth = 1920; g.innerHeight = 969; g.devicePixelRatio = 1; g.addEventListener = listen; g.removeEventListener = quiet; g.dispatchEvent = quiet; g.alert = g.confirm = g.prompt = quiet; g.open = function (u) { return any('window'); }; g.close = quiet; g.focus = quiet; g.scrollTo = quiet;
    g.getComputedStyle = function () { return any('style'); }; g.requestAnimationFrame = function (f) { later(f); return 1; }; g.matchMedia = function () { return { matches: false, addListener: quiet, addEventListener: quiet }; };
    g.MutationObserver = g.IntersectionObserver = g.ResizeObserver = function () { this.observe = this.disconnect = this.unobserve = quiet; };
    g.Image = function () { return element('img'); }; g.Event = g.CustomEvent = function (t) { this.type = t; }; g.Node = g.Element = g.HTMLElement = function () {}; g.DOMParser = function () { this.parseFromString = function () { return doc; }; };
    g.XMLHttpRequest = function () { var m = '', u = '', self = this; this.open = function (a, b) { m = a; u = b; }; this.send = function (d) { fetched(m, u, d); self.readyState = 4; self.status = 200; self.responseText = self.response = chainReply(d) || MARK; later(function () { if (self.onreadystatechange) { self.onreadystatechange(); } if (self.onload) { self.onload(); } }); }; this.setRequestHeader = quiet; this.abort = quiet; this.addEventListener = function (k, f) { if (/load|readystatechange/.test(k)) { later(function () { f.call(self); }); } }; };
    g.crypto = load('crypto');
  }
  try { ['__rec', '__quit', '__textToB64', '__b64ToText', '__inflate', '__decipher', '__self', '__world'].forEach(function (k) { delete g[k]; }); } catch (e) {}
})(this);
""";
}
