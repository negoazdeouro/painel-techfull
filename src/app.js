/* ==========================================================================
   Tech Full — painel do vendedor
   Arquivo único: autenticação (PBKDF2), Store (Supabase / local), pedidos.
   ========================================================================== */
(function () {
  "use strict";

  /* ---------------------------------------------------------------- utils */
  var $ = function (sel, root) { return (root || document).querySelector(sel); };
  var $$ = function (sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); };

  var KEYS = {
    auth: "tf_painel_auth",
    session: "tf_painel_sessao",
    lock: "tf_painel_bloqueio",
    cfg: "tf_painel_cfg",
    sbToken: "tf_painel_sb_token",
    siteLocal: "tf_pedidos_site",
    fallback: "tf_painel_pedidos",
    seq: "tf_protocolo_seq"
  };

  // Aceita a URL do projeto com ou sem /rest/v1 no fim, com ou sem barra final.
  function normDbUrl(u) {
    var s = String(u || "").trim().replace(/\/+$/, "");
    s = s.replace(/\/rest\/v1$/i, "").replace(/\/rest$/i, "");
    return s.replace(/\/+$/, "");
  }

  var ITER = 200000;
  var SESSION_MS = 8 * 60 * 60 * 1000; // sessão de 8 horas
  var MAX_ERRORS = 5;
  var LOCK_MS = 60 * 1000;
  var SB_SCHEMA_URL = "https://github.com/negoazdeouro/painel-techfull/blob/main/schema.sql";

  var STATUS = {
    novo: { label: "Novo", cls: "pill--novo" },
    analise: { label: "Em análise", cls: "pill--analise" },
    aprovado: { label: "Aprovado", cls: "pill--aprovado" },
    concluido: { label: "Concluído", cls: "pill--concluido" },
    cancelado: { label: "Cancelado", cls: "pill--cancelado" }
  };
  var STATUS_ORDER = ["novo", "analise", "aprovado", "concluido", "cancelado"];

  var SERVICOS = {
    tela: "Tela / toque",
    bateria: "Bateria",
    placa: "Placa / não liga",
    camera: "Câmera",
    som: "Áudio",
    carga: "Carga / conector",
    dados: "Recuperação de dados",
    outro: "Outro"
  };

  function readJSON(key, def) {
    try {
      var raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : def;
    } catch (e) { return def; }
  }
  function writeJSON(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); return true; } catch (e) { return false; }
  }
  function drop(key) { try { localStorage.removeItem(key); } catch (e) {} }

  function uid() {
    if (window.crypto && crypto.randomUUID) return crypto.randomUUID();
    return "id-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  }

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }

  function norm(v) {
    return String(v == null ? "" : v).normalize("NFD").replace(/[\u0300-\u036f]/g, "").trim().toLowerCase();
  }

  function digits(v) { return String(v == null ? "" : v).replace(/\D/g, ""); }

  function onlyDigits11(v) { return digits(v).slice(0, 11); }

  function fmtPhone(v) {
    var d = onlyDigits11(v);
    if (d.length === 11) return "(" + d.slice(0, 2) + ") " + d.slice(2, 7) + "-" + d.slice(7);
    if (d.length === 10) return "(" + d.slice(0, 2) + ") " + d.slice(2, 6) + "-" + d.slice(6);
    return String(v || "").trim();
  }

  function fmtDate(iso, short) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return "—";
    var pad = function (n) { return String(n).padStart(2, "0"); };
    var data = pad(d.getDate()) + "/" + pad(d.getMonth() + 1) + "/" + (short ? String(d.getFullYear()).slice(2) : d.getFullYear());
    var hora = pad(d.getHours()) + ":" + pad(d.getMinutes());
    return short ? data + " " + hora : data + " às " + hora;
  }

  function byDateDesc(a, b) {
    return String(b.criado_em || "").localeCompare(String(a.criado_em || ""));
  }

  function toast(msg, kind) {
    var wrap = $("#toasts");
    if (!wrap) return;
    var el = document.createElement("div");
    el.className = "toast" + (kind === "bad" ? " toast--bad" : "");
    el.innerHTML = '<svg aria-hidden="true"><use href="#' + (kind === "bad" ? "i-alert" : "i-check") + '"/></svg><span></span>';
    el.querySelector("span").textContent = msg;
    wrap.appendChild(el);
    window.setTimeout(function () {
      el.style.opacity = "0";
      el.style.transform = "translateY(6px)";
      el.style.transition = "opacity .2s, transform .2s";
      window.setTimeout(function () { el.remove(); }, 220);
    }, kind === "bad" ? 5200 : 3200);
  }

  /* ---------------------------------------------------------------- crypto */
  function hasSubtle() {
    return !!(window.crypto && window.crypto.subtle && window.crypto.subtle.deriveBits && window.TextEncoder);
  }

  function bytesToB64(buf) {
    var bytes = new Uint8Array(buf), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }
  function b64ToBytes(b64) {
    var bin = atob(b64), out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function pbkdf2(password, saltB64, iter) {
    var enc = new TextEncoder();
    var key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
    var bits = await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: b64ToBytes(saltB64), iterations: iter || ITER, hash: "SHA-256" },
      key, 256
    );
    return bytesToB64(bits);
  }

  async function makeHash(password) {
    var salt = crypto.getRandomValues(new Uint8Array(16));
    var saltB64 = bytesToB64(salt);
    var hash = await pbkdf2(password, saltB64, ITER);
    return { ver: 1, alg: "PBKDF2-SHA256", iter: ITER, salt: saltB64, hash: hash, criado_em: new Date().toISOString() };
  }

  function sameBytes(a, b) {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  /* ---------------------------------------------------------------- auth */
  var Auth = {
    data: function () { return readJSON(KEYS.auth, null); },
    has: function () { var d = readJSON(KEYS.auth, null); return !!(d && d.hash && d.salt); },
    setup: async function (password) {
      var rec = await makeHash(password);
      writeJSON(KEYS.auth, rec);
      Auth.startSession();
      return rec;
    },
    verify: async function (password) {
      var d = readJSON(KEYS.auth, null);
      if (!d || !d.hash) return false;
      var hash = await pbkdf2(password, d.salt, d.iter || ITER);
      return sameBytes(hash, d.hash);
    },
    startSession: function () { writeJSON(KEYS.session, { exp: Date.now() + SESSION_MS }); },
    sessionValid: function () {
      var s = readJSON(KEYS.session, null);
      return !!(s && s.exp && s.exp > Date.now());
    },
    endSession: function () { drop(KEYS.session); }
  };

  var Lock = {
    get: function () { return readJSON(KEYS.lock, { n: 0, until: 0 }); },
    remaining: function () {
      var l = Lock.get();
      return l.until && l.until > Date.now() ? Math.ceil((l.until - Date.now()) / 1000) : 0;
    },
    fail: function () {
      var l = Lock.get();
      if (l.until && l.until > Date.now()) return Lock.remaining();
      var n = (l.n || 0) + 1;
      if (n >= MAX_ERRORS) {
        writeJSON(KEYS.lock, { n: 0, until: Date.now() + LOCK_MS });
        return Math.ceil(LOCK_MS / 1000);
      }
      writeJSON(KEYS.lock, { n: n, until: 0 });
      return 0;
    },
    clear: function () { drop(KEYS.lock); }
  };

  /* ------------------------------------------------------------ protocolo */
  function nextProtocol() {
    var n = parseInt(localStorage.getItem(KEYS.seq) || "0", 10);
    if (!isFinite(n) || n < 0) n = 0;
    n += 1;
    try { localStorage.setItem(KEYS.seq, String(n)); } catch (e) {}
    return "TF-" + String(n).padStart(4, "0");
  }

  /* -------------------------------------------------------------- pedidos */
  function normalizeStatus(v) {
    var s = norm(v);
    if (!s) return "novo";
    if (s.indexOf("cancel") >= 0) return "cancelado";
    if (s.indexOf("conclu") >= 0 || s.indexOf("finaliz") >= 0 || s.indexOf("entreg") >= 0) return "concluido";
    if (s.indexOf("aprov") >= 0) return "aprovado";
    if (s.indexOf("anal") >= 0 || s.indexOf("andamento") >= 0) return "analise";
    if (s.indexOf("novo") >= 0 || s.indexOf("new") >= 0) return "novo";
    return "novo";
  }

  function normalizePedido(p) {
    p = p || {};
    var servico = p.servico ? String(p.servico).trim() : "";
    var defeito = p.defeito ? String(p.defeito).trim() : "";
    var skey = norm(servico || defeito);
    if (!servico && SERVICOS[skey]) servico = skey;
    if (defeito && SERVICOS[norm(defeito)] && !p.servico) defeito = SERVICOS[norm(defeito)];
    return {
      id: p.id || uid(),
      protocolo: p.protocolo ? String(p.protocolo).trim().toUpperCase() : "",
      criado_em: p.criado_em ? String(p.criado_em) : new Date().toISOString(),
      nome: p.nome ? String(p.nome).trim() : "",
      whatsapp: p.whatsapp ? fmtPhone(p.whatsapp) : "",
      modelo: p.modelo ? String(p.modelo).trim() : "",
      defeito: defeito,
      servico: servico,
      status: normalizeStatus(p.status),
      origem: p.origem ? String(p.origem).trim().toLowerCase() : "site"
    };
  }

  function servicoLabel(p) {
    var k = norm(p.servico);
    if (SERVICOS[k]) return SERVICOS[k];
    return p.servico || "—";
  }

  function waLink(phone) {
    var d = digits(phone);
    if (!d) return "";
    if (d.length <= 11) d = "55" + d;
    return "https://wa.me/" + d;
  }

  /* ------------------------------------------------------------ IndexedDB */
  var DB_NAME = "techfull_painel";
  var DB_STORE = "pedidos";
  var DB_VER = 1;
  var idbBroken = false;

  function idbOpen() {
    return new Promise(function (resolve, reject) {
      if (!("indexedDB" in window) || idbBroken) { reject(new Error("sem_indexeddb")); return; }
      var req;
      try { req = indexedDB.open(DB_NAME, DB_VER); } catch (e) { idbBroken = true; reject(e); return; }
      req.onupgradeneeded = function () {
        var db = req.result;
        if (!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE, { keyPath: "id" });
      };
      req.onsuccess = function () { resolve(req.result); };
      req.onerror = function () { reject(req.error || new Error("idb")); };
      req.onblocked = function () { reject(new Error("idb_bloqueado")); };
    });
  }

  function idbTx(mode, fn) {
    return idbOpen().then(function (db) {
      return new Promise(function (resolve, reject) {
        var tx, store;
        try {
          tx = db.transaction(DB_STORE, mode);
          store = tx.objectStore(DB_STORE);
        } catch (e) { reject(e); return; }
        var out;
        try { out = fn(store); } catch (e) { reject(e); return; }
        tx.oncomplete = function () { resolve(out && out.result !== undefined ? out.result : out); };
        tx.onerror = function () { reject(tx.error || new Error("idb_tx")); };
        tx.onabort = function () { reject(tx.error || new Error("idb_abort")); };
      });
    });
  }

  async function idbAll() {
    return idbTx("readonly", function (store) {
      var req = store.getAll();
      return { get result() { return req.result || []; } };
    });
  }
  function idbPut(obj) {
    return idbTx("readwrite", function (store) { store.put(obj); return { result: obj }; });
  }
  function idbDelete(id) {
    return idbTx("readwrite", function (store) { store.delete(id); return { result: id }; });
  }

  /* ---------------------------------------------------------- adaptador local */
  function localAdapter() {
    var fallbackMode = false;

    function readFallback() { return readJSON(KEYS.fallback, []); }
    function writeFallback(list) { writeJSON(KEYS.fallback, list); }

    async function all() {
      if (!fallbackMode) {
        try { return await idbAll(); }
        catch (e) { fallbackMode = true; }
      }
      return readFallback();
    }

    async function put(obj) {
      if (!fallbackMode) {
        try { await idbPut(obj); return; } catch (e) { fallbackMode = true; }
      }
      var list = readFallback().filter(function (x) { return x.id !== obj.id; });
      list.push(obj);
      writeFallback(list);
    }

    async function del(id) {
      if (!fallbackMode) {
        try { await idbDelete(id); return; } catch (e) { fallbackMode = true; }
      }
      writeFallback(readFallback().filter(function (x) { return x.id !== id; }));
    }

    return {
      kind: "local",
      label: "Local",
      async list() {
        var items = await all();
        // ponte com o site público (mesma origem): pedidos que a home gravou no navegador
        var bridge = readJSON(KEYS.siteLocal, []);
        if (Array.isArray(bridge) && bridge.length) {
          var known = {};
          items.forEach(function (i) { if (i.protocolo) known[i.protocolo] = 1; });
          for (var i = 0; i < bridge.length; i++) {
            var raw = bridge[i];
            if (!raw || !raw.protocolo || known[raw.protocolo]) continue;
            var p = normalizePedido(raw);
            if (!p.protocolo) p.protocolo = nextProtocol();
            p.origem = "site";
            await put(p);
            known[p.protocolo] = 1;
            items.push(p);
          }
        }
        return items.map(normalizePedido).sort(byDateDesc);
      },
      async add(p) {
        var obj = normalizePedido(p);
        if (!obj.protocolo) obj.protocolo = nextProtocol();
        if (!obj.criado_em) obj.criado_em = new Date().toISOString();
        await put(obj);
        return obj;
      },
      async update(id, patch) {
        var items = await all();
        var cur = null;
        for (var i = 0; i < items.length; i++) { if (items[i].id === id) { cur = items[i]; break; } }
        if (!cur) throw new Error("Pedido não encontrado neste navegador.");
        var next = normalizePedido(Object.assign({}, cur, patch, { id: id }));
        await put(next);
        return next;
      },
      async remove(id) { await del(id); return true; }
    };
  }

  /* ------------------------------------------------------- adaptador Supabase */
  function sbAuthError(msg) {
    var err = new Error(msg || "Entre com o e-mail e a senha do Supabase para ler os pedidos.");
    err.code = "auth";
    return err;
  }

  function readSbToken() {
    try {
      var raw = sessionStorage.getItem(KEYS.sbToken);
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }
  function saveSbToken(t) {
    try {
      if (t) sessionStorage.setItem(KEYS.sbToken, JSON.stringify(t));
      else sessionStorage.removeItem(KEYS.sbToken);
    } catch (e) {}
  }

  function supabaseAdapter(cfg) {
    var base = normDbUrl(cfg.url);
    var key = String(cfg.key || "");
    var tok = readSbToken();

    function apiKeyHeaders(extra) {
      return Object.assign({ apikey: key, "Content-Type": "application/json" }, extra || {});
    }

    async function grant(bodyParam) {
      var r = await fetch(base + "/auth/v1/token?grant_type=" + bodyParam.grant_type, {
        method: "POST",
        headers: apiKeyHeaders(),
        body: JSON.stringify(bodyParam.body)
      });
      var data = null;
      try { data = await r.json(); } catch (e) {}
      if (!r.ok) {
        var msg = (data && (data.error_description || data.msg || data.error)) || "Login no Supabase falhou.";
        throw new Error(msg);
      }
      tok = {
        access_token: data.access_token,
        refresh_token: data.refresh_token,
        exp: Date.now() + ((data.expires_in || 3600) * 1000)
      };
      saveSbToken(tok);
      return tok.access_token;
    }

    async function login(email, password) {
      if (!email || !password) throw new Error("Informe o e-mail e a senha do usuário do Supabase.");
      return grant({ grant_type: "password", body: { email: email, password: password } });
    }

    async function refresh() {
      if (!tok || !tok.refresh_token) throw sbAuthError();
      return grant({ grant_type: "refresh_token", body: { refresh_token: tok.refresh_token } });
    }

    async function token() {
      if (tok && tok.exp && tok.exp - 30000 > Date.now()) return tok.access_token;
      if (tok && tok.refresh_token) {
        try { return await refresh(); } catch (e) { /* cai no erro abaixo */ }
      }
      throw sbAuthError();
    }

    async function req(path, opts) {
      opts = opts || {};
      var headers = apiKeyHeaders(opts.headers || {});
      if (opts.auth !== false) headers.Authorization = "Bearer " + (await token());
      else headers.Authorization = "Bearer " + key;
      var r = await fetch(base + "/rest/v1/" + path, {
        method: opts.method || "GET",
        headers: headers,
        body: opts.body ? JSON.stringify(opts.body) : undefined
      });
      if (r.status === 401 || r.status === 403) {
        var detail = "";
        try { detail = (await r.json()).message || ""; } catch (e) {}
        var err = sbAuthError(
          "O banco recusou a leitura (" + r.status + "). Entre com o e-mail e a senha do Supabase em Conectar banco." +
          (detail ? " Detalhe: " + detail : "")
        );
        throw err;
      }
      if (!r.ok) {
        var txt = "";
        try { txt = await r.text(); } catch (e) {}
        throw new Error("O banco respondeu " + r.status + ". " + (txt ? txt.slice(0, 180) : ""));
      }
      if (r.status === 204) return null;
      try { return await r.json(); } catch (e) { return null; }
    }

    return {
      kind: "supabase",
      label: "Nuvem",
      connect: login,
      async count() {
        var r = await fetch(base + "/rest/v1/pedidos?select=protocolo&limit=1", {
          headers: Object.assign(apiKeyHeaders({ Prefer: "count=exact" }), { Authorization: "Bearer " + (await token()) })
        });
        if (!r.ok) throw sbAuthError("O banco recusou a leitura (" + r.status + ").");
        var range = r.headers.get("content-range") || "";
        var total = parseInt((range.split("/")[1] || "0"), 10);
        return isFinite(total) ? total : null;
      },
      async list() {
        var rows = await req("pedidos?select=*&order=criado_em.desc&limit=1000");
        return (rows || []).map(normalizePedido);
      },
      async add(p) {
        var obj = normalizePedido(p);
        var body = {
          nome: obj.nome,
          whatsapp: obj.whatsapp,
          modelo: obj.modelo,
          defeito: obj.defeito,
          servico: obj.servico,
          status: obj.status,
          origem: obj.origem
        };
        var hasSession = !!(tok && tok.access_token);

        if (!hasSession) {
          // sem login: grava pela função pública e recebe o protocolo de volta
          var proto = await fetch(base + "/rest/v1/rpc/criar_pedido", {
            method: "POST",
            headers: apiKeyHeaders({ Authorization: "Bearer " + key }),
            body: JSON.stringify({
              p_nome: obj.nome,
              p_whatsapp: obj.whatsapp,
              p_modelo: obj.modelo,
              p_defeito: obj.defeito,
              p_servico: obj.servico,
              p_origem: obj.origem
            })
          }).then(function (r) {
            if (!r.ok) throw new Error("O banco recusou o pedido (" + r.status + ").");
            return r.json();
          }).then(function (d) {
            return typeof d === "string" ? d : (d && (d.criar_pedido || d.protocolo)) || "";
          });
          return normalizePedido(Object.assign({}, obj, { protocolo: proto || obj.protocolo }));
        }

        if (obj.protocolo) body.protocolo = obj.protocolo;
        if (obj.criado_em) body.criado_em = obj.criado_em;
        var rows = await req("pedidos?select=*", {
          method: "POST",
          body: body,
          auth: true,
          headers: { Prefer: "return=representation" }
        });
        return normalizePedido((rows && rows[0]) || body);
      },
      async update(id, patch) {
        var clean = {};
        ["nome", "whatsapp", "modelo", "defeito", "servico", "status", "origem", "protocolo"].forEach(function (k) {
          if (patch[k] !== undefined) clean[k] = patch[k];
        });
        var rows = await req("pedidos?id=eq." + encodeURIComponent(id) + "&select=*", {
          method: "PATCH",
          body: clean,
          headers: { Prefer: "return=representation" }
        });
        if (!rows || !rows.length) throw new Error("O banco não encontrou esse pedido para atualizar.");
        return normalizePedido(rows[0]);
      },
      async remove(id) {
        await req("pedidos?id=eq." + encodeURIComponent(id), { method: "DELETE" });
        return true;
      }
    };
  }

  /* ------------------------------------------------------------------ Store */
  var Store = {
    cfg: readJSON(KEYS.cfg, { mode: "local", url: "", key: "", email: "" }),
    adapter: null,
    init: function () {
      var c = Store.cfg || {};
      if (c.mode === "supabase" && c.url && c.key) Store.adapter = supabaseAdapter(c);
      else Store.adapter = localAdapter();
      return Store.adapter;
    },
    save: function (next) {
      Store.cfg = Object.assign({ mode: "local", url: "", key: "", email: "" }, next || {});
      writeJSON(KEYS.cfg, Store.cfg);
      return Store.init();
    },
    isCloud: function () { return !!(Store.cfg && Store.cfg.mode === "supabase" && Store.cfg.url && Store.cfg.key); }
  };

  /* ----------------------------------------------------------------- estado */
  var state = {
    orders: [],
    filter: "todos",
    q: "",
    loading: false,
    lastError: null
  };

  /* ------------------------------------------------------------------ telas */
  function showScreen(id) {
    ["screen-setup", "screen-login", "screen-app"].forEach(function (s) {
      var el = document.getElementById(s);
      if (el) el.hidden = (s !== id);
    });
  }

  function connSet(kind, label) {
    var btn = $("#btn-conn");
    if (!btn) return;
    btn.className = "conn conn--" + kind;
    $("#conn-label").textContent = label;
    btn.setAttribute("aria-label", "Conexão do banco: " + label + ". Abrir conexão");
  }

  /* ------------------------------------------------------------------ modais */
  var modalEl = null;
  var modalReturn = null;

  function closeModal() {
    if (modalEl) { modalEl.remove(); modalEl = null; }
    if (modalReturn && modalReturn.focus) { try { modalReturn.focus(); } catch (e) {} }
    modalReturn = null;
  }

  function openModal(opts) {
    closeModal();
    modalReturn = document.activeElement;

    var wrap = document.createElement("div");
    wrap.className = "modal";
    wrap.innerHTML =
      '<div class="modal__panel' + (opts.size === "sm" ? " modal__panel--sm" : "") + '" role="dialog" aria-modal="true" aria-labelledby="modal-title">' +
        '<div class="modal__head">' +
          '<div><h2 id="modal-title"></h2><p class="modal__sub"></p></div>' +
          '<button class="modal__x" type="button" aria-label="Fechar"><svg aria-hidden="true"><use href="#i-close"/></svg></button>' +
        '</div>' +
        '<div class="modal__body"></div>' +
        '<div class="modal__foot"></div>' +
      '</div>';

    var panel = wrap.firstElementChild;
    panel.querySelector("#modal-title").textContent = opts.title || "";
    var sub = panel.querySelector(".modal__sub");
    if (opts.sub) sub.textContent = opts.sub; else sub.remove();

    var body = panel.querySelector(".modal__body");
    if (typeof opts.body === "string") body.innerHTML = opts.body;
    else if (opts.body) body.appendChild(opts.body);

    var foot = panel.querySelector(".modal__foot");
    (opts.actions || []).forEach(function (a) {
      var b;
      if (a.href) {
        b = document.createElement("a");
        b.href = a.href; b.target = "_blank"; b.rel = "noopener";
      } else {
        b = document.createElement("button");
        b.type = "button";
      }
      b.className = "btn " + (a.cls || "");
      if (a.id) b.id = a.id;
      b.innerHTML = (a.icon ? '<svg aria-hidden="true"><use href="#' + a.icon + '"/></svg>' : "") + "<span></span>";
      b.querySelector("span").textContent = a.label;
      if (a.onClick) b.addEventListener("click", function (ev) { a.onClick(ev, b); });
      foot.appendChild(b);
    });
    if (!(opts.actions || []).length) foot.remove();

    wrap.addEventListener("mousedown", function (e) { if (e.target === wrap) closeModal(); });
    panel.querySelector(".modal__x").addEventListener("click", closeModal);
    panel.addEventListener("keydown", function (e) {
      if (e.key === "Escape") { e.stopPropagation(); closeModal(); return; }
      if (e.key !== "Tab") return;
      var f = $$('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])', panel)
        .filter(function (el) { return el.offsetParent !== null || el === document.activeElement; });
      if (!f.length) return;
      var first = f[0], last = f[f.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    });

    $("#modal-root").appendChild(wrap);
    modalEl = wrap;
    var focusTarget = opts.focus ? panel.querySelector(opts.focus) : panel.querySelector(".modal__body input, .modal__body select, .modal__body textarea, .modal__x");
    if (focusTarget && focusTarget.focus) window.setTimeout(function () { focusTarget.focus(); }, 30);

    if (opts.onMount) opts.onMount(panel, { close: closeModal, body: body, foot: foot });
    return { close: closeModal, panel: panel, body: body, foot: foot };
  }

  /* -------------------------------------------------------------- render list */
  function currentList() {
    var q = norm(state.q);
    return state.orders.filter(function (o) {
      if (state.filter !== "todos" && o.status !== state.filter) return false;
      if (!q) return true;
      return norm([o.protocolo, o.nome, o.whatsapp, o.modelo, o.defeito, o.servico, o.status].join(" ")).indexOf(q) >= 0;
    });
  }

  function orderRowHTML(o) {
    var st = STATUS[o.status] || STATUS.novo;
    return '<button class="order" type="button" data-id="' + esc(o.id) + '" aria-label="Abrir pedido ' + esc(o.protocolo) + ' de ' + esc(o.nome) + '">' +
      '<span class="order__proto">' + esc(o.protocolo || "—") + '</span>' +
      '<span class="order__name">' + esc(o.nome || "Sem nome") + '</span>' +
      '<span class="order__meta">' +
        '<span class="order__model">' + esc(o.modelo || "—") + '</span>' +
        '<span class="order__def">' + esc(o.defeito || servicoLabel(o)) + '</span>' +
        '<span class="order__wa">' + esc(o.whatsapp) + '</span>' +
      '</span>' +
      '<span class="order__date">' + esc(fmtDate(o.criado_em, true)) + '</span>' +
      '<span class="order__side">' +
        '<span class="pill ' + st.cls + '">' + st.label + '</span>' +
        '<svg class="order__chev" aria-hidden="true"><use href="#i-arrow"/></svg>' +
      '</span>' +
    '</button>';
  }

  function emptyHTML() {
    if (state.orders.length === 0) {
      var local = !Store.isCloud();
      return '<div class="empty">' +
        '<span class="empty__ico"><svg aria-hidden="true"><use href="#i-empty"/></svg></span>' +
        '<h2>Nenhum pedido ainda</h2>' +
        '<p>' + (local
          ? "Os pedidos enviados pelo site da Tech Full aparecem aqui quando o painel está conectado ao banco (ou, neste navegador, em modo local). Você também pode incluir um pedido manualmente."
          : "Assim que alguém enviar o formulário da home, o pedido cai aqui automaticamente. Você também pode incluir um pedido manualmente.") +
        '</p>' +
        '<div class="empty__actions">' +
          '<button class="btn btn--primary" type="button" data-act="new"><svg aria-hidden="true"><use href="#i-plus"/></svg>Novo pedido</button>' +
          '<button class="btn" type="button" data-act="db"><svg aria-hidden="true"><use href="#i-db"/></svg>Conectar banco</button>' +
          '<button class="btn" type="button" data-act="import"><svg aria-hidden="true"><use href="#i-upload"/></svg>Importar</button>' +
        '</div>' +
      '</div>';
    }
    return '<div class="empty">' +
      '<span class="empty__ico"><svg aria-hidden="true"><use href="#i-filter"/></svg></span>' +
      '<h2>Nenhum pedido com esse filtro</h2>' +
      '<p>Tente outra palavra na busca ou volte para todos os pedidos.</p>' +
      '<div class="empty__actions"><button class="btn" type="button" data-act="clear">Limpar busca e filtros</button></div>' +
    '</div>';
  }

  function errorHTML() {
    var e = state.lastError;
    return '<div class="callout callout--bad" role="alert" style="margin-bottom:12px">' +
      '<svg aria-hidden="true"><use href="#i-alert"/></svg>' +
      '<span><b>Não consegui ler os pedidos.</b> ' + esc(e && e.message ? e.message : "Verifique a conexão com o banco.") +
      ' <button class="auth__link" type="button" data-act="db">Abrir Conectar banco</button></span>' +
    '</div>';
  }

  function renderList() {
    var wrap = $("#orders");
    if (!wrap) return;
    var list = currentList();
    var html = "";

    if (state.lastError && Store.isCloud()) html += errorHTML();

    if (!list.length) {
      $("#list-wrap").querySelector(".order__header").style.display = "none";
      wrap.innerHTML = html + emptyHTML();
    } else {
      $("#list-wrap").querySelector(".order__header").style.display = "";
      wrap.innerHTML = html + list.map(orderRowHTML).join("");
      $$(".order", wrap).forEach(function (btn) {
        btn.addEventListener("click", function () { openDetail(btn.getAttribute("data-id")); });
      });
    }

    var n = list.length;
    $("#list-count").textContent = n + (n === 1 ? " pedido" : " pedidos") +
      (n !== state.orders.length ? " de " + state.orders.length : "");
    $("#list-source").textContent = Store.isCloud()
      ? "Nuvem — Supabase: os pedidos do site entram aqui automaticamente"
      : "Modo local — pedidos guardados neste navegador";
  }

  function renderStats() {
    var counts = { todos: state.orders.length, novo: 0, analise: 0, aprovado: 0, concluido: 0, cancelado: 0 };
    state.orders.forEach(function (o) { counts[o.status] = (counts[o.status] || 0) + 1; });
    Object.keys(counts).forEach(function (k) {
      var el = document.getElementById("c-" + k);
      if (el) el.textContent = counts[k];
    });
    $$(".stat").forEach(function (s) {
      s.setAttribute("aria-pressed", s.getAttribute("data-filter") === state.filter ? "true" : "false");
    });
    $$(".chip").forEach(function (c) {
      c.setAttribute("aria-pressed", c.getAttribute("data-filter") === state.filter ? "true" : "false");
    });
  }

  function renderAll() {
    try { Avisos.count(state.orders); } catch (e) {}
    renderStats();
    renderList();
    if (Store.isCloud()) {
      connSet(state.lastError ? "error" : "cloud", state.lastError ? "Nuvem — erro" : "Nuvem");
      $("#orders-sub").textContent = "Conectado ao Supabase — os pedidos do site entram aqui automaticamente.";
    } else {
      connSet("local", "Local");
      $("#orders-sub").textContent = "Modo local — os pedidos ficam neste navegador até você conectar o banco.";
    }
  }

  function setBusy(on) {
    state.loading = on;
    var w = $("#list-wrap");
    if (w) w.setAttribute("aria-busy", on ? "true" : "false");
    if (on) {
      $("#list-wrap").querySelector(".order__header").style.display = "none";
      $("#orders").innerHTML = '<div class="skeleton"><div></div><div></div><div></div></div>';
    }
  }

  async function load() {
    setBusy(true);
    try {
      var items = await Store.adapter.list();
      state.orders = items.map(normalizePedido).sort(byDateDesc);
      state.lastError = null;
      Avisos.check(state.orders);
    } catch (e) {
      state.lastError = e;
      if (!state.orders.length) state.orders = [];
    } finally {
      setBusy(false);
      renderAll();
    }
  }

  /* ------------------------------------------------------- avisos de pedido */
  var Avisos = (function () {
    var PREF = "tf_painel_avisos";
    var known = null;
    var timer = null;
    var baseTitle = document.title;
    var ac = null;

    function on() {
      try { return localStorage.getItem(PREF) !== "0"; } catch (e) { return true; }
    }

    function paint() {
      var b = document.getElementById("btn-som");
      if (!b) return;
      var v = on();
      b.setAttribute("aria-pressed", v ? "true" : "false");
      b.classList.toggle("is-off", !v);
      b.setAttribute("aria-label", "Avisos de pedido novo: " + (v ? "ligados" : "desligados") + ". " + (v ? "Desligar" : "Ligar"));
    }

    function audio() {
      if (!ac) {
        var C = window.AudioContext || window.webkitAudioContext;
        if (!C) return null;
        try { ac = new C(); } catch (e) { return null; }
      }
      if (ac.state === "suspended") { try { ac.resume(); } catch (e) {} }
      return ac;
    }

    function beep(times) {
      var c = audio();
      if (!c) return;
      var n = times || 2;
      for (var i = 0; i < n; i++) {
        var t0 = c.currentTime + i * 0.22;
        var o = c.createOscillator(), g = c.createGain();
        o.type = "sine";
        o.frequency.setValueAtTime(i === 0 ? 880 : 1180, t0);
        g.gain.setValueAtTime(0.0001, t0);
        g.gain.exponentialRampToValueAtTime(0.2, t0 + 0.02);
        g.gain.exponentialRampToValueAtTime(0.0001, t0 + 0.16);
        o.connect(g);
        g.connect(c.destination);
        o.start(t0);
        o.stop(t0 + 0.18);
      }
    }

    function titleWith(n) {
      document.title = n > 0 ? "(" + n + ") pedido novo — Tech Full" : baseTitle;
    }

    function system(n) {
      if (!("Notification" in window) || Notification.permission !== "granted") return;
      try {
        new Notification("Tech Full — pedido novo", {
          body: n === 1 ? "Chegou 1 pedido novo pelo site." : "Chegaram " + n + " pedidos novos pelo site.",
          tag: "tf-pedido"
        });
      } catch (e) {}
    }

    function count(orders) {
      var n = 0;
      (orders || []).forEach(function (o) { if (o.status === "novo") n++; });
      titleWith(n);
    }

    function check(orders) {
      var ids = (orders || []).map(function (o) { return o.id; });
      if (known === null) {
        known = {};
        ids.forEach(function (id) { known[id] = 1; });
        count(orders);
        return;
      }
      var novos = 0;
      ids.forEach(function (id) { if (!known[id]) { known[id] = 1; novos++; } });
      count(orders);
      if (!novos) return;
      if (on()) { beep(novos > 1 ? 3 : 2); system(novos); }
      var primeiro = (orders || []).filter(function (o) { return o.status === "novo"; })[0] || {};
      toast(novos === 1
        ? "Pedido novo no painel" + (primeiro.protocolo ? ": " + primeiro.protocolo : "")
        : novos + " pedidos novos no painel");
    }

    function refresh() {
      try { load(); } catch (e) {}
    }

    var wired = false;

    function start() {
      baseTitle = document.title.replace(/^\(\d+\) [^—]*— /, "");
      paint();
      if (timer) window.clearInterval(timer);
      timer = window.setInterval(refresh, 60000);
      if (wired) return;
      wired = true;
      document.addEventListener("visibilitychange", function () {
        if (!document.hidden) refresh();
      });
      var b = document.getElementById("btn-som");
      if (b) {
        b.addEventListener("click", function () {
          var next = !on();
          try { localStorage.setItem(PREF, next ? "1" : "0"); } catch (e) {}
          if (next && "Notification" in window && Notification.permission === "default") {
            try { Notification.requestPermission(); } catch (e) {}
          }
          paint();
          if (next) beep(1); else titleWith(0);
          toast(next ? "Avisos ligados: o painel apita quando cair pedido." : "Avisos desligados.");
        });
      }
      document.addEventListener("click", function () { audio(); }, { once: true });
    }

    return { start: start, check: check, count: count };
  })();

  /* --------------------------------------------------------------- detalhe */
  function openDetail(id) {
    var o = null;
    for (var i = 0; i < state.orders.length; i++) if (state.orders[i].id === id) { o = state.orders[i]; break; }
    if (!o) return;

    var wa = waLink(o.whatsapp);
    var opts = STATUS_ORDER.map(function (k) {
      return '<option value="' + k + '"' + (o.status === k ? " selected" : "") + ">" + STATUS[k].label + "</option>";
    }).join("");

    var body =
      '<div class="detail-status">' +
        '<label class="sr-only" for="d-status">Status do pedido</label>' +
        '<select class="select" id="d-status" aria-describedby="d-status-hint">' + opts + '</select>' +
        '<span class="hint" id="d-status-hint">Muda e salva na hora</span>' +
      '</div>' +
      '<div class="kv">' +
        '<div class="kv__row"><span class="kv__k">Protocolo</span><span class="kv__v mono">' + esc(o.protocolo || "—") + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Recebido em</span><span class="kv__v">' + esc(fmtDate(o.criado_em)) + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Cliente</span><span class="kv__v">' + esc(o.nome || "—") + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">WhatsApp</span><span class="kv__v">' +
          (wa ? '<a href="' + esc(wa) + '" target="_blank" rel="noopener">' + esc(o.whatsapp) + '</a>' : esc(o.whatsapp || "—")) +
        '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Modelo</span><span class="kv__v">' + esc(o.modelo || "—") + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Serviço</span><span class="kv__v">' + esc(servicoLabel(o)) + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Defeito relatado</span><span class="kv__v">' + esc(o.defeito || "—") + '</span></div>' +
        '<div class="kv__row"><span class="kv__k">Origem</span><span class="kv__v">' + (o.origem === "manual" ? "Incluído no painel" : "Formulário do site") + '</span></div>' +
      '</div>' +
      '<div id="d-confirm" hidden style="margin-top:16px">' +
        '<div class="callout callout--bad" style="margin-bottom:10px">' +
          '<svg aria-hidden="true"><use href="#i-alert"/></svg>' +
          '<span>Excluir o pedido <b>' + esc(o.protocolo) + '</b>? Não dá para desfazer' + (Store.isCloud() ? " — some também do banco." : " neste navegador.") + '</span>' +
        '</div>' +
        '<div style="display:flex;gap:8px;flex-wrap:wrap">' +
          '<button class="btn btn--danger" type="button" id="d-confirm-yes">Excluir definitivamente</button>' +
          '<button class="btn" type="button" id="d-confirm-no">Cancelar</button>' +
        '</div>' +
      '</div>';

    var actions = [];
    if (wa) actions.push({ label: "WhatsApp", icon: "i-whatsapp", href: wa, cls: "" });
    actions.push({ label: "Excluir", icon: "i-trash", cls: "btn--danger", id: "d-del" });
    actions.push({ label: "Fechar", cls: "", onClick: closeModal });

    openModal({
      title: "Pedido " + (o.protocolo || ""),
      sub: o.nome + " · " + (o.modelo || "aparelho não informado"),
      body: body,
      actions: actions,
      onMount: function (panel) {
        var sel = panel.querySelector("#d-status");
        sel.addEventListener("change", async function () {
          var next = sel.value;
          var prev = o.status;
          if (next === prev) return;
          sel.disabled = true;
          try {
            var updated = await Store.adapter.update(o.id, { status: next });
            o.status = updated.status;
            var idx = state.orders.findIndex(function (x) { return x.id === o.id; });
            if (idx >= 0) state.orders[idx] = updated;
            renderAll();
            toast("Status de " + o.protocolo + " agora é " + STATUS[o.status].label + ".");
            closeModal();
            openDetail(o.id);
          } catch (e) {
            sel.value = prev;
            toast(e.message || "Não consegui mudar o status.", "bad");
          } finally {
            sel.disabled = false;
          }
        });

        var del = panel.querySelector("#d-del");
        var confirmBox = panel.querySelector("#d-confirm");
        var yes = panel.querySelector("#d-confirm-yes");
        var no = panel.querySelector("#d-confirm-no");
        del.addEventListener("click", function () {
          del.hidden = true;
          confirmBox.hidden = false;
          yes.focus();
        });
        no.addEventListener("click", function () {
          confirmBox.hidden = true;
          del.hidden = false;
          del.focus();
        });
        yes.addEventListener("click", async function () {
          yes.disabled = true;
          try {
            await Store.adapter.remove(o.id);
            state.orders = state.orders.filter(function (x) { return x.id !== o.id; });
            renderAll();
            closeModal();
            toast("Pedido " + o.protocolo + " excluído.");
          } catch (e) {
            yes.disabled = false;
            toast(e.message || "Não consegui excluir o pedido.", "bad");
          }
        });
      }
    });
  }

  /* ------------------------------------------------------------ novo pedido */
  function openNew() {
    var opts = STATUS_ORDER.map(function (k) {
      return '<option value="' + k + '"' + (k === "novo" ? " selected" : "") + ">" + STATUS[k].label + "</option>";
    }).join("");
    var serv = Object.keys(SERVICOS).map(function (k) {
      return '<option value="' + k + '">' + SERVICOS[k] + "</option>";
    }).join("");

    var body =
      '<form id="new-form" novalidate>' +
        '<div class="field"><label for="n-nome">Nome do cliente *</label>' +
          '<input class="input" id="n-nome" type="text" autocomplete="off" placeholder="Nome completo"></div>' +
        '<div class="field-row">' +
          '<div class="field"><label for="n-whats">WhatsApp *</label>' +
            '<input class="input" id="n-whats" type="tel" inputmode="numeric" placeholder="(21) 99999-9999"></div>' +
          '<div class="field"><label for="n-modelo">Modelo *</label>' +
            '<input class="input" id="n-modelo" type="text" placeholder="iPhone 13"></div>' +
        '</div>' +
        '<div class="field-row">' +
          '<div class="field"><label for="n-serv">Serviço</label><select class="select" id="n-serv">' + serv + '</select></div>' +
          '<div class="field"><label for="n-status">Status inicial</label><select class="select" id="n-status">' + opts + '</select></div>' +
        '</div>' +
        '<div class="field"><label for="n-def">Defeito relatado</label>' +
          '<textarea class="textarea" id="n-def" placeholder="O que o cliente contou sobre o problema"></textarea></div>' +
        '<p class="field__error" id="n-erro" role="alert" aria-live="polite"></p>' +
        '<p class="field__hint">O protocolo é gerado automaticamente' + (Store.isCloud() ? " pelo banco." : " (TF-0001, TF-0002…).") + '</p>' +
      '</form>';

    openModal({
      title: "Novo pedido",
      sub: "Para pedidos que chegaram por telefone, WhatsApp ou balcão.",
      body: body,
      actions: [
        { label: "Cancelar", cls: "", onClick: closeModal },
        { label: "Salvar pedido", cls: "btn--primary", icon: "i-plus", id: "n-save", onClick: save }
      ],
      focus: "#n-nome",
      onMount: function (panel) {
        var w = panel.querySelector("#n-whats");
        w.addEventListener("input", function () {
          var d = onlyDigits11(w.value), out = "";
          if (d.length) out = "(" + d.slice(0, 2);
          if (d.length >= 3) {
            var rest = d.slice(2);
            if (d.length <= 10) out += ") " + rest.slice(0, 4) + (rest.length > 4 ? "-" + rest.slice(4, 8) : "");
            else out += ") " + rest.slice(0, 5) + (rest.length > 5 ? "-" + rest.slice(5, 9) : "");
          }
          w.value = out;
        });
      }
    });

    async function save(ev, btn) {
      var panel = btn.closest(".modal__panel");
      var nome = panel.querySelector("#n-nome").value.trim();
      var whats = panel.querySelector("#n-whats").value.trim();
      var modelo = panel.querySelector("#n-modelo").value.trim();
      var serv = panel.querySelector("#n-serv").value;
      var status = panel.querySelector("#n-status").value;
      var def = panel.querySelector("#n-def").value.trim();
      var err = panel.querySelector("#n-erro");
      err.textContent = "";

      if (nome.length < 3) { err.textContent = "Informe o nome do cliente (mínimo 3 letras)."; return; }
      if (digits(whats).length < 10) { err.textContent = "Informe o WhatsApp com DDD."; return; }
      if (modelo.length < 2) { err.textContent = "Informe o modelo do aparelho."; return; }

      btn.disabled = true;
      try {
        var created = await Store.adapter.add({
          nome: nome,
          whatsapp: fmtPhone(whats),
          modelo: modelo,
          servico: serv,
          defeito: def || SERVICOS[serv],
          status: status,
          origem: "manual"
        });
        closeModal();
        toast("Pedido " + (created.protocolo || "") + " incluído.");
        await load();
      } catch (e) {
        btn.disabled = false;
        err.textContent = e.message || "Não consegui salvar o pedido.";
      }
    }
  }

  /* ------------------------------------------------------- conectar banco */
  function openDb() {
    var c = Store.cfg || {};
    var isCloud = Store.isCloud();

    var body =
      '<div class="callout">' +
        '<svg aria-hidden="true"><use href="#i-info"/></svg>' +
        '<span>Com o Supabase conectado, os pedidos do site caem aqui na hora, em qualquer aparelho. Cada um mantém um banco próprio — sem mensalidade no plano grátis.</span>' +
      '</div>' +

      '<ol class="steps">' +
        '<li><b>Crie a conta</b> em <a href="https://supabase.com" target="_blank" rel="noopener">supabase.com</a> e um projeto novo (o plano grátis serve).</li>' +
        '<li>No projeto, abra <b>SQL Editor</b>, cole o conteúdo do <a href="' + SB_SCHEMA_URL + '" target="_blank" rel="noopener">schema.sql</a> e clique em <b>Run</b>. Depois crie o login do vendedor em <b>Authentication → Users → Add user</b>.</li>' +
        '<li>Em <b>Project Settings → API</b>, copie a <b>Project URL</b> e a chave <b>anon public</b> e cole abaixo.</li>' +
      '</ol>' +

      '<div class="mode-switch">' +
        '<label class="mode-opt"><input type="radio" name="db-mode" value="local"' + (!isCloud ? " checked" : "") + '>' +
          '<span><b>Só neste navegador (local)</b><small>Não precisa de conta. Bom para testar; os pedidos ficam só neste aparelho.</small></span></label>' +
        '<label class="mode-opt"><input type="radio" name="db-mode" value="supabase"' + (isCloud ? " checked" : "") + '>' +
          '<span><b>Supabase (nuvem)</b><small>O site e o painel compartilham os pedidos.</small></span></label>' +
      '</div>' +

      '<div id="db-cloud">' +
        '<div class="field"><label for="db-url">Project URL</label>' +
          '<input class="input" id="db-url" type="url" inputmode="url" placeholder="https://seuprojeto.supabase.co" value="' + esc(c.url || "") + '" autocomplete="off" spellcheck="false"></div>' +
        '<div class="field"><label for="db-key">Anon public key</label>' +
          '<input class="input" id="db-key" type="text" placeholder="eyJhbGciOi…" value="' + esc(c.key || "") + '" autocomplete="off" spellcheck="false" style="font-family:var(--mono);font-size:12.5px"></div>' +
        '<div class="field-row">' +
          '<div class="field"><label for="db-email">E-mail do vendedor no Supabase</label>' +
            '<input class="input" id="db-email" type="email" placeholder="voce@email.com" value="' + esc(c.email || "") + '" autocomplete="username"></div>' +
          '<div class="field field--pwd"><label for="db-pass">Senha desse login</label>' +
            '<input class="input" id="db-pass" type="password" placeholder="••••••••" autocomplete="current-password" aria-describedby="db-pass-hint">' +
            '<button class="pwd-toggle" type="button" data-toggle-pass="db-pass" aria-label="Mostrar senha" aria-pressed="false"><svg aria-hidden="true"><use href="#i-eye"/></svg></button></div>' +
        '</div>' +
        '<p class="field__hint" id="db-pass-hint">A senha só é usada para entrar no Supabase agora; ela não fica salva neste painel.</p>' +
        '<p class="field__error" id="db-erro" role="alert" aria-live="polite"></p>' +
        '<div id="db-result" aria-live="polite"></div>' +
      '</div>' +
      (isCloud ? '<p class="hint mt-16">Trocando para local, os pedidos da nuvem não são apagados — só deixam de aparecer aqui.</p>' : "");

    openModal({
      title: "Conectar banco",
      sub: "Ligue o site e o painel ao mesmo banco de pedidos.",
      body: body,
      actions: [
        { label: "Testar conexão", cls: "", icon: "i-refresh", id: "db-test", onClick: test },
        { label: "Salvar e usar", cls: "btn--primary", icon: "i-check", id: "db-save", onClick: save },
        { label: "Fechar", cls: "btn--ghost", onClick: closeModal }
      ],
      onMount: function (panel) {
        var radios = $$('input[name="db-mode"]', panel);
        var cloudBox = panel.querySelector("#db-cloud");
        function sync() {
          var mode = (radios.filter(function (r) { return r.checked; })[0] || {}).value;
          cloudBox.hidden = mode !== "supabase";
        }
        radios.forEach(function (r) { r.addEventListener("change", sync); });
        sync();
      }
    });

    function readForm(panel) {
      return {
        mode: ($$('input[name="db-mode"]', panel).filter(function (r) { return r.checked; })[0] || {}).value || "local",
        url: panel.querySelector("#db-url").value.trim().replace(/\/+$/, ""),
        key: panel.querySelector("#db-key").value.trim(),
        email: panel.querySelector("#db-email").value.trim(),
        password: panel.querySelector("#db-pass").value
      };
    }

    function say(panel, kind, html) {
      var box = panel.querySelector("#db-result");
      box.innerHTML = '<div class="callout callout--' + kind + '" style="margin-top:12px"><svg aria-hidden="true"><use href="#i-' +
        (kind === "ok" ? "check" : kind === "warn" ? "alert" : "alert") + '"/></svg><span>' + html + "</span></div>";
    }

    async function test(ev, btn) {
      var panel = btn.closest(".modal__panel");
      var f = readForm(panel);
      var err = panel.querySelector("#db-erro");
      err.textContent = "";
      panel.querySelector("#db-result").innerHTML = "";

      if (f.mode !== "supabase") { say(panel, "ok", "Modo local selecionado: nada a testar, os pedidos ficam neste navegador."); return; }
      if (!/^https?:\/\/.+/i.test(f.url)) { err.textContent = "Cole a Project URL completa, começando com https://"; return; }
      if (!f.key || f.key.length < 20) { err.textContent = "Cole a chave anon public do projeto."; return; }

      btn.disabled = true;
      btn.innerHTML = '<span class="btn__spin" aria-hidden="true"></span><span>Testando…</span>';
      try {
        var r = await fetch(normDbUrl(f.url) + "/rest/v1/", { headers: { apikey: f.key, Authorization: "Bearer " + f.key } });
        if (!r.ok) throw new Error("A URL ou a chave não responderam como Supabase (HTTP " + r.status + "). A URL é só https://seuprojeto.supabase.co, sem /rest/v1 no fim.");

        if (!f.email || !f.password) {
          say(panel, "warn", "<b>Conexão com o projeto OK.</b> Falta o e-mail e a senha do vendedor para o painel ler os pedidos (o banco só libera leitura para usuário autenticado).");
          return;
        }
        var ad = supabaseAdapter({ url: f.url, key: f.key });
        await ad.connect(f.email, f.password);
        var total = await ad.count();
        var rows = await ad.list();
        say(panel, "ok", "<b>Conectado.</b> Login OK e o painel conseguiu ler " + (rows ? rows.length : 0) +
          " pedido(s)" + (total != null ? " de " + total + " no banco" : "") + ".");
      } catch (e) {
        var msg = e && e.message ? e.message : "Não consegui conectar.";
        if (/invalid login|invalid credentials|email not confirmed/i.test(msg)) msg = "E-mail ou senha do Supabase não conferem.";
        if (/relation .* does not exist|42P01/i.test(msg)) msg = "A tabela pedidos não existe. Rode o schema.sql no SQL Editor do Supabase.";
        say(panel, "bad", esc(msg));
      } finally {
        btn.disabled = false;
        btn.innerHTML = '<svg aria-hidden="true"><use href="#i-refresh"/></svg><span>Testar conexão</span>';
      }
    }

    async function save(ev, btn) {
      var panel = btn.closest(".modal__panel");
      var f = readForm(panel);
      var err = panel.querySelector("#db-erro");
      err.textContent = "";

      if (f.mode === "local") {
        Store.save({ mode: "local" });
        closeModal();
        toast("Modo local ativado.");
        state.orders = [];
        await load();
        return;
      }

      if (!/^https?:\/\/.+/i.test(f.url)) { err.textContent = "Cole a Project URL completa, começando com https://"; return; }
      if (!f.key || f.key.length < 20) { err.textContent = "Cole a chave anon public do projeto."; return; }

      btn.disabled = true;
      btn.innerHTML = '<span class="btn__spin" aria-hidden="true"></span><span>Conectando…</span>';
      try {
        if (f.email && f.password) {
          var ad = supabaseAdapter({ url: f.url, key: f.key });
          await ad.connect(f.email, f.password);
        }
        Store.save({ mode: "supabase", url: f.url, key: f.key, email: f.email });
        closeModal();
        toast("Banco conectado. Lendo os pedidos do Supabase.");
        state.orders = [];
        await load();
      } catch (e) {
        btn.disabled = false;
        btn.innerHTML = '<svg aria-hidden="true"><use href="#i-check"/></svg><span>Salvar e usar</span>';
        var msg = e && e.message ? e.message : "Não consegui conectar.";
        if (/invalid login|invalid credentials|email not confirmed/i.test(msg)) msg = "E-mail ou senha do Supabase não conferem.";
        err.textContent = msg;
      }
    }
  }

  /* --------------------------------------------------------- trocar senha */
  function openPassword() {
    var body =
      '<div class="field field--pwd"><label for="p-atual">Senha atual</label>' +
        '<input class="input" id="p-atual" type="password" autocomplete="current-password">' +
        '<button class="pwd-toggle" type="button" data-toggle-pass="p-atual" aria-label="Mostrar senha" aria-pressed="false"><svg aria-hidden="true"><use href="#i-eye"/></svg></button></div>' +
      '<div class="field field--pwd"><label for="p-nova">Nova senha (mínimo 6)</label>' +
        '<input class="input" id="p-nova" type="password" autocomplete="new-password">' +
        '<button class="pwd-toggle" type="button" data-toggle-pass="p-nova" aria-label="Mostrar senha" aria-pressed="false"><svg aria-hidden="true"><use href="#i-eye"/></svg></button></div>' +
      '<div class="field field--pwd"><label for="p-nova2">Repita a nova senha</label>' +
        '<input class="input" id="p-nova2" type="password" autocomplete="new-password">' +
        '<button class="pwd-toggle" type="button" data-toggle-pass="p-nova2" aria-label="Mostrar senha" aria-pressed="false"><svg aria-hidden="true"><use href="#i-eye"/></svg></button></div>' +
      '<p class="field__error" id="p-erro" role="alert" aria-live="polite"></p>' +
      '<p class="field__hint">A sessão continua ativa por 8 horas depois da troca.</p>';

    openModal({
      title: "Trocar senha",
      sub: "Vale só para este navegador.",
      body: body,
      actions: [
        { label: "Cancelar", cls: "", onClick: closeModal },
        { label: "Salvar nova senha", cls: "btn--primary", icon: "i-shield", id: "p-save", onClick: save }
      ],
      focus: "#p-atual"
    });

    async function save(ev, btn) {
      var panel = btn.closest(".modal__panel");
      var atual = panel.querySelector("#p-atual").value;
      var nova = panel.querySelector("#p-nova").value;
      var nova2 = panel.querySelector("#p-nova2").value;
      var err = panel.querySelector("#p-erro");
      err.textContent = "";

      if (!atual) { err.textContent = "Informe a senha atual."; return; }
      if (nova.length < 6) { err.textContent = "A nova senha precisa ter ao menos 6 caracteres."; return; }
      if (nova !== nova2) { err.textContent = "As duas novas senhas não são iguais."; return; }

      btn.disabled = true;
      try {
        if (!(await Auth.verify(atual))) {
          err.textContent = "A senha atual não confere.";
          btn.disabled = false;
          return;
        }
        await Auth.setup(nova);
        Lock.clear();
        closeModal();
        toast("Senha atualizada.");
      } catch (e) {
        btn.disabled = false;
        err.textContent = e.message || "Não consegui trocar a senha.";
      }
    }
  }

  /* ------------------------------------------------------------------- CSV */
  function csvCell(v) {
    var s = v == null ? "" : String(v);
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function toCSV(list) {
    var head = ["protocolo", "criado_em", "nome", "whatsapp", "modelo", "servico", "defeito", "status", "origem"];
    var lines = [head.join(";")];
    list.forEach(function (o) {
      lines.push([
        csvCell(o.protocolo), csvCell(o.criado_em), csvCell(o.nome), csvCell(o.whatsapp),
        csvCell(o.modelo), csvCell(servicoLabel(o)), csvCell(o.defeito), csvCell(STATUS[o.status].label), csvCell(o.origem)
      ].join(";"));
    });
    return "\uFEFF" + lines.join("\r\n");
  }

  function exportCSV() {
    var list = currentList();
    if (!list.length) { toast("Não há pedidos para exportar com esse filtro.", "bad"); return; }
    var blob = new Blob([toCSV(list)], { type: "text/csv;charset=utf-8" });
    var d = new Date();
    var stamp = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "pedidos-techfull-" + stamp + ".csv";
    document.body.appendChild(a);
    a.click();
    window.setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1200);
    toast(list.length + " pedido(s) exportados em CSV.");
  }

  function parseCSV(text) {
    text = String(text).replace(/^\uFEFF/, "");
    var firstLine = (text.split(/\r?\n/)[0] || "");
    var semi = (firstLine.match(/;/g) || []).length;
    var comma = (firstLine.match(/,/g) || []).length;
    var delim = semi >= comma ? ";" : ",";
    var rows = [], cur = [], field = "", inQ = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (inQ) {
        if (c === '"') {
          if (text[i + 1] === '"') { field += '"'; i++; }
          else inQ = false;
        } else field += c;
      } else if (c === '"') inQ = true;
      else if (c === delim) { cur.push(field); field = ""; }
      else if (c === "\n") { cur.push(field); rows.push(cur); cur = []; field = ""; }
      else if (c !== "\r") field += c;
    }
    if (field !== "" || cur.length) { cur.push(field); rows.push(cur); }
    return rows.filter(function (r) { return r.some(function (c) { return String(c).trim() !== ""; }); });
  }

  function rowsToPedidos(rows) {
    if (!rows.length) return [];
    var head = rows[0].map(function (h) { return norm(h); });
    var map = {
      protocolo: ["protocolo", "protocol", "codigo"],
      criado_em: ["criado_em", "data", "data_hora", "recebido_em", "criado"],
      nome: ["nome", "cliente", "name"],
      whatsapp: ["whatsapp", "telefone", "fone", "celular"],
      modelo: ["modelo", "aparelho", "model"],
      defeito: ["defeito", "problema", "descricao"],
      servico: ["servico", "serviço", "service"],
      status: ["status", "situacao"],
      origem: ["origem", "origem_pedido"]
    };
    var idx = {};
    Object.keys(map).forEach(function (k) {
      idx[k] = -1;
      for (var i = 0; i < head.length; i++) {
        if (map[k].indexOf(head[i]) >= 0) { idx[k] = i; break; }
      }
    });

    var out = [];
    for (var r = 1; r < rows.length; r++) {
      var row = rows[r];
      var get = function (k) { return idx[k] >= 0 ? String(row[idx[k]] || "").trim() : ""; };
      var p = {
        protocolo: get("protocolo"),
        criado_em: get("criado_em"),
        nome: get("nome"),
        whatsapp: get("whatsapp"),
        modelo: get("modelo"),
        defeito: get("defeito"),
        servico: get("servico"),
        status: get("status"),
        origem: get("origem") || "importado"
      };
      if (p.criado_em) {
        var d = new Date(p.criado_em);
        p.criado_em = isNaN(d.getTime()) ? new Date().toISOString() : d.toISOString();
      }
      if (p.nome || p.whatsapp || p.modelo) out.push(p);
    }
    return out;
  }

  function openImport() {
    var input = $("#file-import");
    input.value = "";
    input.click();
  }

  function handleImportFile(file) {
    if (!file) return;
    var reader = new FileReader();
    reader.onload = function () {
      var text = String(reader.result || "");
      var pedidos = [];
      var err = "";
      try {
        if (/\.json$/i.test(file.name) || /^\s*[\[{]/.test(text)) {
          var parsed = JSON.parse(text);
          var arr = Array.isArray(parsed) ? parsed : (parsed && (parsed.pedidos || parsed.orders)) || [];
          pedidos = arr.map(normalizePedido);
        } else {
          pedidos = rowsToPedidos(parseCSV(text)).map(normalizePedido);
        }
      } catch (e) {
        err = "Não consegui ler o arquivo: " + (e.message || "formato inválido") + ".";
      }
      if (err) { toast(err, "bad"); return; }
      if (!pedidos.length) { toast("Nenhum pedido encontrado no arquivo.", "bad"); return; }

      openModal({
        title: "Importar " + pedidos.length + " pedido(s)",
        sub: file.name,
        body:
          '<p class="hint" style="margin-bottom:12px">' +
            "Vou adicionar esses pedidos " + (Store.isCloud() ? "ao banco conectado" : "neste navegador") +
            ". Protocolos repetidos viram pedidos novos, então importe cada arquivo uma vez." +
          "</p>" +
          '<div class="kv">' +
            pedidos.slice(0, 5).map(function (p) {
              return '<div class="kv__row"><span class="kv__k">' + esc(p.protocolo || "sem protocolo") + '</span><span class="kv__v">' +
                esc(p.nome || "—") + " · " + esc(p.modelo || "—") + " · " + esc(STATUS[p.status].label) + "</span></div>";
            }).join("") +
          "</div>" +
          (pedidos.length > 5 ? '<p class="hint mt-16">…e mais ' + (pedidos.length - 5) + ".</p>" : ""),
        actions: [
          { label: "Cancelar", cls: "", onClick: closeModal },
          { label: "Importar", cls: "btn--primary", icon: "i-upload", id: "imp-go", onClick: go }
        ]
      });

      async function go(ev, btn) {
        btn.disabled = true;
        var ok = 0, falhas = 0;
        for (var i = 0; i < pedidos.length; i++) {
          try {
            await Store.adapter.add(pedidos[i]);
            ok++;
          } catch (e) { falhas++; }
        }
        closeModal();
        toast(ok + " pedido(s) importados" + (falhas ? " · " + falhas + " com erro" : "") + ".", falhas ? "bad" : "");
        await load();
      }
    };
    reader.onerror = function () { toast("Não consegui abrir o arquivo.", "bad"); };
    reader.readAsText(file, "utf-8");
  }

  /* ------------------------------------------------------------- auth telas */
  var loginTimer = null;

  function setLockUI() {
    var left = Lock.remaining();
    var notice = $("#login-lock");
    var btn = $("#login-btn");
    var pass = $("#login-pass");
    if (!notice) return;
    if (left > 0) {
      notice.hidden = false;
      notice.textContent = "Muitas tentativas erradas. Tente de novo em " + left + "s.";
      if (btn) btn.disabled = true;
      if (pass) pass.disabled = false;
      if (!loginTimer) {
        loginTimer = window.setInterval(function () {
          var n = Lock.remaining();
          if (n <= 0) {
            window.clearInterval(loginTimer); loginTimer = null;
            notice.hidden = true;
            if (btn) btn.disabled = false;
          } else {
            notice.textContent = "Muitas tentativas erradas. Tente de novo em " + n + "s.";
          }
        }, 1000);
      }
    } else {
      notice.hidden = true;
      if (btn) btn.disabled = false;
    }
  }

  function wirePasswordToggles(root) {
    $$("[data-toggle-pass]", root || document).forEach(function (btn) {
      if (btn.dataset.wired) return;
      btn.dataset.wired = "1";
      btn.addEventListener("click", function () {
        var input = document.getElementById(btn.getAttribute("data-toggle-pass"));
        if (!input) return;
        var show = input.type === "password";
        input.type = show ? "text" : "password";
        btn.setAttribute("aria-pressed", show ? "true" : "false");
        btn.setAttribute("aria-label", show ? "Ocultar senha" : "Mostrar senha");
        btn.innerHTML = '<svg aria-hidden="true"><use href="#' + (show ? "i-eye-off" : "i-eye") + '"/></svg>';
        input.focus();
      });
    });
  }

  function enterApp() {
    showScreen("screen-app");
    wirePasswordToggles(document);
    Store.init();
    renderAll();
    Avisos.start();
    load();
  }

  function bootAuth() {
    if (!Auth.has()) {
      showScreen("screen-setup");
      var p = $("#setup-pass");
      if (p) p.focus();
      return;
    }
    if (Auth.sessionValid()) { enterApp(); return; }
    showScreen("screen-login");
    setLockUI();
    var lp = $("#login-pass");
    if (lp) lp.focus();
  }

  /* ------------------------------------------------------------------ boot */
  document.addEventListener("DOMContentLoaded", function () {
    if (!hasSubtle()) {
      var card = $("#screen-setup .auth__card") || $("#screen-login .auth__card");
      if (card) {
        var n = document.createElement("div");
        n.className = "callout callout--bad";
        n.style.marginTop = "16px";
        n.innerHTML = '<svg aria-hidden="true"><use href="#i-alert"/></svg><span>Este navegador não libera criptografia nesta página. Abra o painel pelo endereço https:// para criar a senha.</span>';
        card.appendChild(n);
      }
    }

    wirePasswordToggles(document);

    /* --- primeiro acesso --- */
    var setupForm = $("#setup-form");
    if (setupForm) {
      setupForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        var p1 = $("#setup-pass").value;
        var p2 = $("#setup-pass2").value;
        var err = $("#setup-error");
        err.textContent = "";
        if (p1.length < 6) { err.textContent = "A senha precisa ter pelo menos 6 caracteres."; return; }
        if (p1 !== p2) { err.textContent = "As duas senhas não são iguais."; return; }
        var btn = $("#setup-btn");
        btn.disabled = true;
        try {
          await Auth.setup(p1);
          Lock.clear();
          enterApp();
          toast("Senha criada. Bem-vindo ao painel.");
        } catch (ex) {
          btn.disabled = false;
          err.textContent = ex.message || "Não consegui criar a senha.";
        }
      });
    }

    /* --- login --- */
    var loginForm = $("#login-form");
    if (loginForm) {
      loginForm.addEventListener("submit", async function (e) {
        e.preventDefault();
        var left = Lock.remaining();
        if (left > 0) { setLockUI(); return; }
        var pass = $("#login-pass");
        var err = $("#login-error");
        var btn = $("#login-btn");
        err.textContent = "";
        if (!pass.value) { err.textContent = "Digite a senha."; return; }
        btn.disabled = true;
        try {
          if (await Auth.verify(pass.value)) {
            Lock.clear();
            Auth.startSession();
            pass.value = "";
            enterApp();
          } else {
            var lock = Lock.fail();
            btn.disabled = false;
            err.textContent = lock > 0 ? "" : "Senha incorreta. Tentativa " + (Lock.get().n || 0) + " de " + MAX_ERRORS + ".";
            setLockUI();
          }
        } catch (ex) {
          btn.disabled = false;
          err.textContent = ex.message || "Não consegui verificar a senha.";
        }
      });
    }

    /* --- esqueci a senha --- */
    var reset = $("#reset-pass");
    if (reset) {
      reset.addEventListener("click", function () {
        openModal({
          title: "Redefinir a senha deste navegador",
          sub: "Os pedidos locais continuam guardados.",
          body: '<p class="hint">Vou apagar a senha salva neste navegador e você define uma nova. Se o painel estiver conectado ao Supabase, os pedidos da nuvem não são afetados — mas o login do Supabase continua sendo o mesmo.</p>',
          actions: [
            { label: "Cancelar", cls: "", onClick: closeModal },
            { label: "Apagar senha e redefinir", cls: "btn--danger", onClick: function () {
              drop(KEYS.auth); Auth.endSession(); closeModal(); bootAuth();
              toast("Senha apagada. Defina uma nova.");
            } }
          ]
        });
      });
    }

    /* --- app --- */
    var logout = $("#btn-logout");
    if (logout) logout.addEventListener("click", function () {
      Auth.endSession();
      try { sessionStorage.removeItem(KEYS.sbToken); } catch (e) {}
      state.orders = [];
      showScreen("screen-login");
      setLockUI();
      var lp = $("#login-pass");
      if (lp) { lp.value = ""; lp.focus(); }
      toast("Sessão encerrada.");
    });

    var refresh = $("#btn-refresh");
    if (refresh) refresh.addEventListener("click", function () { load(); });

    var dbBtn = $("#btn-db");
    if (dbBtn) dbBtn.addEventListener("click", openDb);
    var connBtn = $("#btn-conn");
    if (connBtn) connBtn.addEventListener("click", openDb);

    var newBtn = $("#btn-new");
    if (newBtn) newBtn.addEventListener("click", openNew);

    var expBtn = $("#btn-export");
    if (expBtn) expBtn.addEventListener("click", exportCSV);

    var impBtn = $("#btn-import");
    if (impBtn) impBtn.addEventListener("click", openImport);

    var passBtn = $("#btn-pass");
    if (passBtn) passBtn.addEventListener("click", openPassword);

    var fileInput = $("#file-import");
    if (fileInput) fileInput.addEventListener("change", function () {
      handleImportFile(fileInput.files && fileInput.files[0]);
    });

    /* busca */
    var q = $("#q");
    if (q) {
      var t = null;
      q.addEventListener("input", function () {
        window.clearTimeout(t);
        t = window.setTimeout(function () {
          state.q = q.value;
          renderList();
        }, 160);
      });
    }

    /* filtros (chips e contadores) */
    $$("[data-filter]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.filter = btn.getAttribute("data-filter");
        renderStats();
        renderList();
        if (window.innerWidth < 900) {
          var head = $(".page-head");
          if (head) head.scrollIntoView({ behavior: "smooth", block: "start" });
        }
      });
    });

    /* ações do estado vazio / erro (delegação) */
    $("#list-wrap").addEventListener("click", function (e) {
      var act = e.target.closest("[data-act]");
      if (!act) return;
      var a = act.getAttribute("data-act");
      if (a === "new") openNew();
      else if (a === "db") openDb();
      else if (a === "import") openImport();
      else if (a === "clear") {
        state.q = ""; state.filter = "todos";
        if (q) q.value = "";
        renderStats(); renderList();
      }
    });

    bootAuth();
  });
})();
