// Strict ES5 - node v0.12.2 on webOS 4 (LG OLED B8) has no ES6 support.
/*
 * lib/adblock-lists.js - custom ad blocklists (local hosts file, online URL
 * lists with scheduled refreshes, Adblock domain syntax, allowed domains, and
 * configurable domain cap).
 */
var crypto = require('crypto');
var fs = require('fs');
var os = require('os');
var path = require('path');
var msg = require('./say').msg;
var util = require('./util');
var fetchLib = require('./fetch');
var iptvParse = require('./iptv-parse');

var DEFAULT_CUSTOM_FILE = '/var/lib/tvweb/adblock_custom.json';
var DEFAULT_MAX_NAMES = 50000;
var ALLOWED_MAX_NAMES = [10000, 50000, 100000, 150000];
var MIN_MAX_NAMES = 1000;
var MAX_MAX_NAMES = 200000;
var MAX_SOURCES = 12;
var MAX_WHITELIST = 500;
var MAX_LABEL = 60;
var DAY_MS = 24 * 3600 * 1000;
var WEEK_MS = 7 * DAY_MS;
var CLOCK_FLOOR_MS = Date.UTC(2026, 0, 1);
var FIRST_CHECK_MS = 120 * 1000;
var CHECK_EVERY_MS = 60 * 60 * 1000;
var WAKE_DELAY_MS = 30 * 1000;

var CUSTOM_SINK_ADDRS = { '0.0.0.0': 1, '127.0.0.1': 1, '::': 1, '::1': 1 };
var CUSTOM_NOT_NAMES = {
  'localhost': 1, 'localhost.localdomain': 1, 'local': 1, 'broadcasthost': 1,
  'ip6-localhost': 1, 'ip6-loopback': 1, 'ip6-localnet': 1, 'ip6-mcastprefix': 1,
  'ip6-allnodes': 1, 'ip6-allrouters': 1, 'ip6-allhosts': 1, '0.0.0.0': 1
};
var HOSTNAME_RE = /^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)+$/;
var COSMETIC_RE = /^\S+#[@?$]?#/;
var ADBLOCK_BLOCK_RE = /^\|\|([a-z0-9._-]+)\^(?:\$(?:important|all|document|doc)(?:,(?:important|all|document|doc))*)?$/i;
var ADBLOCK_ALLOW_RE = /^@@\|\|([a-z0-9._-]+)\^(?:\$(?:important|all|document|doc)(?:,(?:important|all|document|doc))*)?$/i;
var SCHEDULES = { off: 1, daily: 1, weekly: 1 };

var customFile = DEFAULT_CUSTOM_FILE;
var config = {};
/** @type {null|function(Object, function(any): void): void} */
var writeSettingsFn = null;
/** @type {null|function(string, string, number, function(any): void): any} */
var fetchFileFn = fetchLib.fetchLimited;
var onTableChange = function (cb) { cb(null); };
var isActiveFn = function () { return true; };
var nowFn = function () { return Date.now(); };
var tmpDir = os.tmpdir();
var allowLoopback = false;
var firstCheckMs = FIRST_CHECK_MS;
var checkEveryMs = CHECK_EVERY_MS;
var wakeDelayMs = WAKE_DELAY_MS;

var stateCache;   // undefined until read; null when no custom list file exists
var mergedCache;  // undefined until built; null when no custom list file exists
var refreshing = false;
var firstTimer = null;
var everyTimer = null;
var wakeTimer = null;

function init(opts) {
  opts = opts || {};
  if (opts.file !== undefined) customFile = opts.file;
  if (opts.config) config = opts.config;
  if (opts.writeSettings !== undefined) writeSettingsFn = opts.writeSettings;
  if (opts.fetchFile !== undefined) fetchFileFn = opts.fetchFile;
  if (opts.onTableChange) onTableChange = opts.onTableChange;
  if (opts.isActive) isActiveFn = opts.isActive;
  if (opts.now) nowFn = opts.now;
  if (opts.tmpDir !== undefined) tmpDir = opts.tmpDir;
  if (opts.allowLoopback !== undefined) allowLoopback = !!opts.allowLoopback;
  if (typeof opts.firstCheckMs === 'number') firstCheckMs = opts.firstCheckMs;
  if (typeof opts.checkEveryMs === 'number') checkEveryMs = opts.checkEveryMs;
  if (typeof opts.wakeDelayMs === 'number') wakeDelayMs = opts.wakeDelayMs;
  invalidate();
}

function invalidate() {
  stateCache = undefined;
  mergedCache = undefined;
}

function invalidateMerged() {
  mergedCache = undefined;
}

function nowIso() {
  return new Date(nowFn()).toISOString();
}

function isMaxNames(v) {
  return typeof v === 'number' && v % 1 === 0 && v >= MIN_MAX_NAMES && v <= MAX_MAX_NAMES;
}

function parseMaxNames(v) {
  var n = v;
  if (typeof v === 'string') {
    var s = v.trim();
    if (!/^\d+$/.test(s)) return null;
    n = parseInt(s, 10);
  }
  return typeof n === 'number' && ALLOWED_MAX_NAMES.indexOf(n) !== -1 ? n : null;
}

function maxNamesFor(adblockConf) {
  var n = adblockConf && adblockConf.maxNames;
  return isMaxNames(n) ? n : DEFAULT_MAX_NAMES;
}

function maxNames() {
  return maxNamesFor(config && config.adblock);
}

function maxBytesFor(n) {
  if (n <= 10000) return 1 * 1024 * 1024;
  if (n <= 50000) return 5 * 1024 * 1024;
  if (n <= 100000) return 8 * 1024 * 1024;
  return 10 * 1024 * 1024;
}

function maxBytes() {
  return maxBytesFor(maxNames());
}

function sizeLabel(bytes) {
  return Math.round(bytes / 1048576 * 10) / 10 + ' MB';
}

function cleanText(s, max) {
  var v = String(s || '').replace(/[\u0000-\u001f\u007f]/g, '').trim();
  return v ? v.slice(0, max) : null;
}

function parseDomain(raw) {
  var n = String(raw || '').trim().toLowerCase().replace(/\.$/, '');
  if (!n || CUSTOM_NOT_NAMES[n] || n.length > 253 || /\.\d+$/.test(n)) return null;
  if (!HOSTNAME_RE.test(n)) return null;
  return n;
}

function isSkippableHeader(line) {
  var ch = line.charAt(0);
  return ch === '!' || ch === '#' || (ch === '[' && line.charAt(line.length - 1) === ']');
}

function parseHostsLine(line, names, seen) {
  var cleaned = line.replace(/#.*/, '').trim();
  if (!cleaned) return 0;
  var parts = cleaned.split(/\s+/);
  if (/^[0-9.]+$/.test(parts[0]) || parts[0].indexOf(':') !== -1) {
    if (!CUSTOM_SINK_ADDRS[parts[0]]) return 1;
    parts = parts.slice(1);
  } else if (parts.length > 1) {
    return 1;
  }
  var skipped = 0;
  for (var i = 0; i < parts.length; i++) {
    var raw = parts[i].toLowerCase().replace(/\.$/, '');
    if (CUSTOM_NOT_NAMES[raw] || seen[raw]) continue;
    var host = parseDomain(raw);
    if (!host) {
      skipped++;
      continue;
    }
    if (seen[host]) continue;
    seen[host] = 1;
    names.push(host);
  }
  return skipped;
}

/*
 * Parse a hosts file, plain domain list, or Adblock domain rules (||domain^,
 * @@||domain^). Uses indexOf scanning so 5-10 MB lists stay light on node 0.12.
 */
function parseCustomHosts(text) {
  var src = String(text || '');
  var len = src.length;
  var names = [];
  var seen = Object.create(null);
  var exempt = null;
  var skipped = 0;
  var pos = 0;
  while (pos < len) {
    var nl = src.indexOf('\n', pos);
    if (nl === -1) nl = len;
    var line = src.slice(pos, nl).replace(/\r$/, '').trim();
    pos = nl + 1;
    if (!line || isSkippableHeader(line)) continue;
    // Domain-scoped cosmetic rules must be skipped before stripping "#".
    if (COSMETIC_RE.test(line)) {
      skipped++;
      continue;
    }
    if (line.indexOf('@@') === 0) {
      var allowMatch = ADBLOCK_ALLOW_RE.exec(line);
      var allowHost = allowMatch ? parseDomain(allowMatch[1]) : null;
      if (allowHost) {
        if (!exempt) exempt = Object.create(null);
        exempt[allowHost] = 1;
      } else {
        skipped++;
      }
      continue;
    }
    if (line.indexOf('||') === 0) {
      var blockMatch = ADBLOCK_BLOCK_RE.exec(line);
      var blockHost = blockMatch ? parseDomain(blockMatch[1]) : null;
      if (!blockHost) {
        skipped++;
      } else if (!seen[blockHost]) {
        seen[blockHost] = 1;
        names.push(blockHost);
      }
      continue;
    }
    skipped += parseHostsLine(line, names, seen);
  }
  if (exempt) {
    var filtered = [];
    for (var i = 0; i < names.length; i++) {
      if (!exempt[names[i]]) filtered.push(names[i]);
    }
    names = filtered;
  }
  return { names: names, skipped: skipped };
}

function emptyState(mode) {
  return {
    version: 2,
    mode: mode === 'replace' ? 'replace' : 'add',
    enabled: true,
    schedule: 'daily',
    lastRefresh: null,
    file: null,
    sources: [],
    whitelist: []
  };
}

function isEmptyState(st) {
  return !st || (!st.file && !st.sources.length && !st.whitelist.length);
}

function cleanNameList(list) {
  if (!Array.isArray(list)) return [];
  var seen = Object.create(null);
  var out = [];
  for (var i = 0; i < list.length; i++) {
    var host = typeof list[i] === 'string' ? parseDomain(list[i]) : null;
    if (!host || seen[host]) continue;
    seen[host] = 1;
    out.push(host);
  }
  return out;
}

function normalizeSource(s) {
  if (!s || typeof s !== 'object' || typeof s.url !== 'string') return null;
  var url = s.url.trim();
  if (!url) return null;
  var id = typeof s.id === 'string' && /^[a-f0-9]{4,32}$/i.test(s.id)
    ? s.id.toLowerCase()
    : crypto.randomBytes(4).toString('hex');
  return {
    id: id,
    url: url,
    name: cleanText(s.name, MAX_LABEL),
    enabled: s.enabled !== false,
    names: Array.isArray(s.names) ? s.names : [],
    skipped: typeof s.skipped === 'number' && s.skipped > 0 ? s.skipped : 0,
    updated: typeof s.updated === 'string' ? s.updated : null,
    lastAttempt: typeof s.lastAttempt === 'string' ? s.lastAttempt : null,
    error: typeof s.error === 'string' && s.error ? s.error : null
  };
}

function readState() {
  if (stateCache !== undefined) return stateCache;
  stateCache = null;
  try {
    var j = JSON.parse(fs.readFileSync(customFile, 'utf8'));
    if (!j || typeof j !== 'object') return null;
    if (j.version === 2) {
      var mode = j.mode === 'replace' ? 'replace' : 'add';
      var st = {
        version: 2,
        mode: mode,
        enabled: j.enabled !== false,
        schedule: SCHEDULES[j.schedule] ? j.schedule : 'daily',
        lastRefresh: typeof j.lastRefresh === 'string' ? j.lastRefresh : null,
        file: null,
        sources: [],
        whitelist: cleanNameList(j.whitelist)
      };
      if (j.file && typeof j.file === 'object' && Array.isArray(j.file.names) && j.file.names.length) {
        st.file = {
          name: cleanText(j.file.name, 120),
          names: j.file.names,
          updated: typeof j.file.updated === 'string' ? j.file.updated : null,
          enabled: j.file.enabled !== false
        };
      }
      if (Array.isArray(j.sources)) {
        for (var i = 0; i < j.sources.length; i++) {
          var src = normalizeSource(j.sources[i]);
          if (src) st.sources.push(src);
        }
      }
      if (!isEmptyState(st)) stateCache = st;
      return stateCache;
    }
    // Legacy v1 layout: a single uploaded hosts file.
    if (Array.isArray(j.names) && j.names.length && (j.mode === 'add' || j.mode === 'replace')) {
      stateCache = {
        version: 2,
        mode: j.mode,
        enabled: j.enabled !== false,
        schedule: 'daily',
        lastRefresh: null,
        file: {
          name: cleanText(j.file, 120),
          names: j.names,
          updated: typeof j.updated === 'string' ? j.updated : null,
          enabled: true
        },
        sources: [],
        whitelist: []
      };
    }
  } catch (e) {}
  return stateCache;
}

function writeState(st) {
  if (isEmptyState(st)) {
    if (fs.existsSync(customFile)) fs.unlinkSync(customFile);
    stateCache = null;
    mergedCache = null;
    return;
  }
  util.writeJsonAtomic(customFile, st, undefined, true);
  stateCache = st;
  mergedCache = undefined;
}

function cloneState(st) {
  if (!st) return null;
  return {
    version: 2,
    mode: st.mode,
    enabled: st.enabled,
    schedule: st.schedule,
    lastRefresh: st.lastRefresh,
    file: st.file ? {
      name: st.file.name,
      names: st.file.names,
      updated: st.file.updated,
      enabled: st.file.enabled
    } : null,
    sources: st.sources.map(function (s) {
      return {
        id: s.id,
        url: s.url,
        name: s.name,
        enabled: s.enabled,
        names: s.names,
        skipped: s.skipped,
        updated: s.updated,
        lastAttempt: s.lastAttempt,
        error: s.error
      };
    }),
    whitelist: st.whitelist.slice()
  };
}

function mergeNames(fileObj, sources, limit) {
  var seen = Object.create(null);
  var out = [];
  var totalRaw = 0;
  function addList(list) {
    if (!Array.isArray(list)) return;
    for (var i = 0; i < list.length; i++) {
      var n = list[i];
      if (!n || seen[n]) continue;
      seen[n] = 1;
      totalRaw++;
      if (limit <= 0 || out.length < limit) out.push(n);
    }
  }
  if (fileObj && fileObj.enabled !== false) addList(fileObj.names);
  for (var i = 0; i < sources.length; i++) {
    if (sources[i].enabled !== false) addList(sources[i].names);
  }
  return { names: out, totalRaw: totalRaw, overLimit: limit > 0 && totalRaw > limit };
}

function countUniqueNames(fileObj, sources) {
  return mergeNames(fileObj, sources, 0).totalRaw;
}

function latestTimestamp(st) {
  var latest = null;
  var bestMs = -1;
  function consider(iso) {
    if (!iso) return;
    var ms = Date.parse(iso);
    if (!isNaN(ms) && ms > bestMs) {
      bestMs = ms;
      latest = iso;
    }
  }
  if (st.file) consider(st.file.updated);
  for (var i = 0; i < st.sources.length; i++) consider(st.sources[i].updated);
  return latest;
}

function buildWhitelistSet(list) {
  var set = Object.create(null);
  for (var i = 0; i < list.length; i++) set[list[i]] = 1;
  return set;
}

function customHosts() {
  if (mergedCache !== undefined) return mergedCache;
  var st = readState();
  if (!st) {
    mergedCache = null;
    return null;
  }
  var limit = maxNames();
  var merged = mergeNames(st.file, st.sources, limit);
  var sourcesMeta = st.sources.map(function (s) {
    return {
      id: s.id,
      url: s.url,
      name: s.name,
      enabled: s.enabled,
      count: s.names.length,
      skipped: s.skipped,
      updated: s.updated,
      lastAttempt: s.lastAttempt,
      error: s.error
    };
  });
  mergedCache = {
    mode: st.mode,
    enabled: st.enabled,
    schedule: st.schedule,
    lastRefresh: st.lastRefresh,
    refreshing: refreshing,
    names: merged.names,
    totalRaw: merged.totalRaw,
    overLimit: merged.overLimit,
    hasBlockLists: !!(st.file || st.sources.length),
    file: st.file ? st.file.name : null,
    localFile: st.file ? {
      name: st.file.name,
      count: st.file.names.length,
      enabled: st.file.enabled,
      updated: st.file.updated
    } : null,
    sources: sourcesMeta,
    whitelist: st.whitelist.slice(),
    whitelistSet: buildWhitelistSet(st.whitelist),
    updated: latestTimestamp(st)
  };
  return mergedCache;
}

function buildSummary(ownCount, shared, blocked) {
  var c = customHosts();
  if (!c) return null;
  return {
    mode: c.mode,
    enabled: c.enabled,
    file: c.file,
    count: c.names.length,
    totalRaw: c.totalRaw,
    overLimit: c.overLimit,
    maxNames: maxNames(),
    maxBytes: maxBytes(),
    maxSources: MAX_SOURCES,
    updated: c.updated,
    lastRefresh: c.lastRefresh,
    schedule: c.schedule,
    refreshing: refreshing,
    localFile: c.localFile,
    sources: c.sources,
    whitelist: c.whitelist,
    whitelistCount: c.whitelist.length,
    shared: shared,
    ownCount: ownCount,
    blocked: blocked
  };
}

function failReply(error, cb, extra) {
  console.log('adblock: hosts list refused: ' + error);
  var out = { ok: false, error: error };
  if (extra) {
    for (var k in extra) {
      if (extra.hasOwnProperty(k)) out[k] = extra[k];
    }
  }
  cb(out);
}

function saveAndApply(st, cb, extra, skipApply) {
  try {
    writeState(st);
  } catch (e) {
    invalidate();
    return failReply(msg('srv.adblock.custom.saveFailed', 'could not save your hosts list: {error}', { error: e.message }), cb);
  }
  var finish = function (err) {
    var out = { ok: !err, error: err || undefined, skipped: extra && extra.skipped || 0 };
    if (extra) {
      for (var k in extra) {
        if (extra.hasOwnProperty(k) && k !== 'skipped') out[k] = extra[k];
      }
    }
    cb(out);
  };
  if (skipApply) return finish(null);
  onTableChange(finish);
}

function validateSourceUrl(raw) {
  var url = typeof raw === 'string' ? raw.trim() : '';
  var bad = fetchLib.validateUrl(url);
  if (bad) return { error: bad };
  if (!iptvParse.safeDerivedUrl(url, allowLoopback)) {
    return { error: msg('srv.adblock.custom.badUrl', 'Enter a valid http:// or https:// address without credentials or localhost.') };
  }
  return { url: url };
}

function tempFilePath() {
  return path.join(tmpDir, 'tvweb-adblock-' + process.pid + '-' + Date.now() + '-' + crypto.randomBytes(4).toString('hex') + '.txt');
}

function fetchAndParse(url, cb) {
  var limitBytes = maxBytes();
  var tmpFile = tempFilePath();
  fetchFileFn(url, tmpFile, limitBytes, function (err) {
    if (err) {
      util.unlinkQuiet(tmpFile);
      return cb(err.message || msg('srv.adblock.custom.fetchFailed', 'could not download the list'));
    }
    var text = '';
    try {
      var stat = fs.statSync(tmpFile);
      if (stat.size > limitBytes) {
        util.unlinkQuiet(tmpFile);
        return cb(msg('srv.fetch.tooBig', 'the file from {host} is over {size}', { host: fetchLib.hostOf(url), size: sizeLabel(limitBytes) }));
      }
      text = fs.readFileSync(tmpFile, 'utf8');
    } catch (e) {
      util.unlinkQuiet(tmpFile);
      return cb(msg('srv.adblock.custom.fetchFailed', 'could not download the list'));
    }
    util.unlinkQuiet(tmpFile);
    var parsed = parseCustomHosts(text);
    if (!parsed.names.length) {
      return cb(msg('srv.adblock.custom.empty', 'No host names found in the file. A hosts file has lines such as 0.0.0.0 ads.example.com, and a plain list has one name on each line.'));
    }
    if (parsed.names.length > maxNames()) {
      return cb(msg('srv.adblock.custom.tooMany', 'the file has {n} names; the most the TV takes is {max}',
                    { n: parsed.names.length, max: maxNames() }));
    }
    cb(null, parsed);
  });
}

function findSourceIndex(st, id) {
  for (var i = 0; i < st.sources.length; i++) {
    if (st.sources[i].id === id) return i;
  }
  return -1;
}

function effectiveSignature(st) {
  if (!st || !st.enabled) return '';
  var merged = mergeNames(st.file, st.sources, maxNames());
  var wl = st.whitelist.slice().sort();
  return st.mode + '|' + wl.join('\n') + '|' + merged.names.join('\n');
}

function checkTotalCap(fileObj, sources, cb) {
  var total = countUniqueNames(fileObj, sources);
  var limit = maxNames();
  if (total > limit) {
    failReply(msg('srv.adblock.custom.tooManyTotal', 'combined lists have {n} names; the current limit is {max}. Disable a list or raise the limit in Server \u203a Advanced.',
                  { n: total, max: limit }), cb);
    return false;
  }
  return true;
}

function handleUpload(opts, kept, cb) {
  if (opts.mode !== 'add' && opts.mode !== 'replace') {
    return failReply(msg('srv.adblock.custom.badMode', 'mode must be add or replace'), cb);
  }
  var parsed = parseCustomHosts(opts.text);
  var limit = maxNames();
  if (!parsed.names.length) {
    return failReply(msg('srv.adblock.custom.empty', 'No host names found in the file. A hosts file has lines such as 0.0.0.0 ads.example.com, and a plain list has one name on each line.'), cb);
  }
  if (parsed.names.length > limit) {
    return failReply(msg('srv.adblock.custom.tooMany', 'the file has {n} names; the most the TV takes is {max}',
                         { n: parsed.names.length, max: limit }), cb);
  }
  var st = cloneState(kept) || emptyState(opts.mode);
  st.file = {
    name: cleanText(opts.file, 120),
    names: parsed.names,
    updated: nowIso(),
    enabled: true
  };
  if (!checkTotalCap(st.file, st.sources, cb)) return;
  st.mode = opts.mode;
  st.enabled = true;
  console.log('adblock: hosts list saved, ' + parsed.names.length + ' names, ' + parsed.skipped + ' left out, ' +
              (st.mode === 'add' ? 'with' : 'instead of') + ' the built-in list, on');
  saveAndApply(st, cb, { skipped: parsed.skipped });
}

function handleAddSource(opts, cb) {
  if (refreshing) return failReply(msg('srv.adblock.custom.refreshBusy', 'lists are already updating'), cb);
  var check = validateSourceUrl(opts.url);
  if (check.error) return failReply(check.error, cb);
  var kept = readState();
  if (kept && kept.sources.length >= MAX_SOURCES) {
    return failReply(msg('srv.adblock.custom.tooManySources', 'at most {max} online lists can be added', { max: MAX_SOURCES }), cb);
  }
  if (kept) {
    for (var i = 0; i < kept.sources.length; i++) {
      if (kept.sources[i].url === check.url) {
        return failReply(msg('srv.adblock.custom.duplicateUrl', 'that list URL has already been added'), cb);
      }
    }
  }
  var name = cleanText(opts.name, MAX_LABEL);
  refreshing = true;
  invalidateMerged();
  fetchAndParse(check.url, function (err, parsed) {
    refreshing = false;
    invalidateMerged();
    if (err) return failReply(err, cb);
    var latest = readState();
    if (latest && latest.sources.length >= MAX_SOURCES) {
      return failReply(msg('srv.adblock.custom.tooManySources', 'at most {max} online lists can be added', { max: MAX_SOURCES }), cb);
    }
    if (latest) {
      for (var j = 0; j < latest.sources.length; j++) {
        if (latest.sources[j].url === check.url) {
          return failReply(msg('srv.adblock.custom.duplicateUrl', 'that list URL has already been added'), cb);
        }
      }
    }
    var st = cloneState(latest) || emptyState(opts.mode);
    if (!latest && SCHEDULES[opts.schedule]) st.schedule = opts.schedule;
    var stamp = nowIso();
    var source = {
      id: crypto.randomBytes(4).toString('hex'),
      url: check.url,
      name: name,
      enabled: true,
      names: parsed.names,
      skipped: parsed.skipped,
      updated: stamp,
      lastAttempt: stamp,
      error: null
    };
    st.sources.push(source);
    if (!checkTotalCap(st.file, st.sources, cb)) return;
    st.enabled = true;
    console.log('adblock: online list added (' + (name || fetchLib.hostOf(check.url)) + '), ' + parsed.names.length + ' names, ' + parsed.skipped + ' left out');
    saveAndApply(st, cb, {
      skipped: parsed.skipped,
      source: {
        id: source.id,
        url: source.url,
        name: source.name,
        enabled: source.enabled,
        count: source.names.length,
        skipped: source.skipped,
        updated: source.updated,
        lastAttempt: source.lastAttempt,
        error: null
      }
    });
  });
}

function handleToggleSource(opts, kept, cb) {
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var st = cloneState(kept);
  var idx = findSourceIndex(st, opts.id);
  if (idx === -1) return failReply(msg('srv.adblock.custom.sourceMissing', 'online list not found'), cb);
  var on = !!opts.enabled;
  st.sources[idx].enabled = on;
  if (on && !checkTotalCap(st.file, st.sources, cb)) return;
  saveAndApply(st, cb, { skipped: 0 });
}

function handleRenameSource(opts, kept, cb) {
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var st = cloneState(kept);
  var idx = findSourceIndex(st, opts.id);
  if (idx === -1) return failReply(msg('srv.adblock.custom.sourceMissing', 'online list not found'), cb);
  st.sources[idx].name = cleanText(opts.name, MAX_LABEL);
  saveAndApply(st, cb, { skipped: 0 }, true);
}

function handleRemoveSource(opts, kept, cb) {
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var st = cloneState(kept);
  var idx = findSourceIndex(st, opts.id);
  if (idx === -1) return failReply(msg('srv.adblock.custom.sourceMissing', 'online list not found'), cb);
  var removed = st.sources.splice(idx, 1)[0];
  console.log('adblock: online list removed (' + (removed.name || fetchLib.hostOf(removed.url)) + ')');
  saveAndApply(st, cb, { skipped: 0 });
}

function handleRefreshSource(opts, kept, cb) {
  if (refreshing) return failReply(msg('srv.adblock.custom.refreshBusy', 'lists are already updating'), cb);
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var idx = findSourceIndex(kept, opts.id);
  if (idx === -1) return failReply(msg('srv.adblock.custom.sourceMissing', 'online list not found'), cb);
  var targetId = kept.sources[idx].id;
  var targetUrl = kept.sources[idx].url;
  refreshing = true;
  invalidateMerged();
  fetchAndParse(targetUrl, function (err, parsed) {
    refreshing = false;
    var latest = readState();
    var st = cloneState(latest);
    var curIdx = st ? findSourceIndex(st, targetId) : -1;
    if (!st || curIdx === -1) {
      invalidateMerged();
      return failReply(msg('srv.adblock.custom.sourceMissing', 'online list not found'), cb);
    }
    var beforeSig = effectiveSignature(st);
    var stamp = nowIso();
    st.sources[curIdx].lastAttempt = stamp;
    if (err) {
      st.sources[curIdx].error = err;
      saveAndApply(st, function () {
        cb({ ok: false, error: err, skipped: 0 });
      }, { skipped: 0 }, true);
      return;
    }
    var candidate = cloneState(st);
    candidate.sources[curIdx].names = parsed.names;
    var total = candidate.sources[curIdx].enabled ? countUniqueNames(candidate.file, candidate.sources) : 0;
    var limit = maxNames();
    if (total > limit) {
      var capErr = msg('srv.adblock.custom.tooManyTotal', 'combined lists have {n} names; the current limit is {max}. Disable a list or raise the limit in Server \u203a Advanced.',
                       { n: total, max: limit });
      st.sources[curIdx].error = capErr;
      saveAndApply(st, function () {
        cb({ ok: false, error: capErr, skipped: 0 });
      }, { skipped: 0 }, true);
      return;
    }
    st.sources[curIdx].names = parsed.names;
    st.sources[curIdx].skipped = parsed.skipped;
    st.sources[curIdx].updated = stamp;
    st.sources[curIdx].error = null;
    var changed = effectiveSignature(st) !== beforeSig;
    console.log('adblock: online list updated (' + (st.sources[curIdx].name || fetchLib.hostOf(targetUrl)) + '), ' +
                parsed.names.length + ' names' + (changed ? '' : ', unchanged'));
    saveAndApply(st, cb, { skipped: parsed.skipped, changed: changed }, !changed);
  });
}

function handleAddWhitelist(opts, kept, cb) {
  var tokens = [];
  if (Array.isArray(opts.domains)) {
    tokens = opts.domains;
  } else if (typeof opts.domains === 'string') {
    tokens = opts.domains.split(/[\s,;]+/);
  } else if (typeof opts.domain === 'string') {
    tokens = [opts.domain];
  }
  var clean = [];
  for (var i = 0; i < tokens.length; i++) {
    var raw = String(tokens[i] || '').trim();
    if (!raw) continue;
    var host = parseDomain(raw);
    if (!host) {
      return failReply(msg('srv.adblock.custom.badDomain', 'invalid domain name: {name}', { name: raw.slice(0, 60) }), cb);
    }
    clean.push(host);
  }
  if (!clean.length) {
    return failReply(msg('srv.adblock.custom.emptyWhitelist', 'Enter a domain name to allow, such as example.com.'), cb);
  }
  var st = cloneState(kept) || emptyState('add');
  var seen = buildWhitelistSet(st.whitelist);
  for (var j = 0; j < clean.length; j++) {
    if (!seen[clean[j]]) {
      seen[clean[j]] = 1;
      st.whitelist.push(clean[j]);
    }
  }
  if (st.whitelist.length > MAX_WHITELIST) {
    return failReply(msg('srv.adblock.custom.tooManyWhitelist', 'at most {max} allowed domains can be saved', { max: MAX_WHITELIST }), cb);
  }
  if (!kept) st.enabled = true;
  saveAndApply(st, cb, { skipped: 0 });
}

function handleRemoveWhitelist(opts, kept, cb) {
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var host = parseDomain(opts.domain);
  var st = cloneState(kept);
  var next = [];
  for (var i = 0; i < st.whitelist.length; i++) {
    if (st.whitelist[i] !== host) next.push(st.whitelist[i]);
  }
  st.whitelist = next;
  saveAndApply(st, cb, { skipped: 0 });
}

function handleClearWhitelist(kept, cb) {
  if (!kept) return cb({ ok: true, skipped: 0 });
  var st = cloneState(kept);
  st.whitelist = [];
  saveAndApply(st, cb, { skipped: 0 });
}

function handleClearFile(kept, cb) {
  if (!kept) return cb({ ok: true, skipped: 0 });
  var st = cloneState(kept);
  st.file = null;
  console.log('adblock: local hosts file removed');
  saveAndApply(st, cb, { skipped: 0 });
}

function handleToggleFile(opts, kept, cb) {
  if (!kept || !kept.file) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var st = cloneState(kept);
  st.file.enabled = !!opts.enabled;
  if (st.file.enabled && !checkTotalCap(st.file, st.sources, cb)) return;
  saveAndApply(st, cb, { skipped: 0 });
}

function handleSetSchedule(opts, kept, cb) {
  if (!SCHEDULES[opts.schedule]) {
    return failReply(msg('srv.adblock.custom.badSchedule', 'schedule must be off, daily or weekly'), cb);
  }
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var st = cloneState(kept);
  st.schedule = opts.schedule;
  saveAndApply(st, cb, { skipped: 0 }, true);
}

function refreshAll(opts, cb) {
  opts = opts || {};
  cb = cb || function () {};
  if (refreshing) return failReply(msg('srv.adblock.custom.refreshBusy', 'lists are already updating'), cb);
  var kept = readState();
  var targets = [];
  if (kept) {
    for (var i = 0; i < kept.sources.length; i++) {
      if (kept.sources[i].enabled) targets.push({ id: kept.sources[i].id, url: kept.sources[i].url });
    }
  }
  if (!targets.length) {
    return cb({ ok: true, refreshed: 0, failed: 0, changed: false, skipped: 0 });
  }
  var beforeSig = effectiveSignature(kept);
  refreshing = true;
  invalidateMerged();
  var refreshed = 0;
  var failed = 0;
  var updates = [];

  function step(idx) {
    if (idx >= targets.length) {
      refreshing = false;
      var latest = readState();
      if (!latest) {
        invalidateMerged();
        return cb({ ok: failed === 0, refreshed: refreshed, failed: failed, changed: false, skipped: 0 });
      }
      var st = cloneState(latest);
      var stamp = nowIso();
      for (var u = 0; u < updates.length; u++) {
        var upd = updates[u];
        var sIdx = findSourceIndex(st, upd.id);
        if (sIdx === -1) continue;
        st.sources[sIdx].lastAttempt = upd.stamp;
        if (upd.err) {
          st.sources[sIdx].error = upd.err;
          continue;
        }
        var candidate = cloneState(st);
        candidate.sources[sIdx].names = upd.parsed.names;
        var total = candidate.sources[sIdx].enabled ? countUniqueNames(candidate.file, candidate.sources) : 0;
        var limit = maxNames();
        if (total > limit) {
          st.sources[sIdx].error = msg('srv.adblock.custom.tooManyTotal',
                                       'combined lists have {n} names; the current limit is {max}. Disable a list or raise the limit in Server \u203a Advanced.',
                                       { n: total, max: limit });
          refreshed--;
          failed++;
          continue;
        }
        st.sources[sIdx].names = upd.parsed.names;
        st.sources[sIdx].skipped = upd.parsed.skipped;
        st.sources[sIdx].updated = upd.stamp;
        st.sources[sIdx].error = null;
      }
      st.lastRefresh = stamp;
      var changed = effectiveSignature(st) !== beforeSig;
      var errMsg = failed ? msg('srv.adblock.custom.someFailed', '{n} online list(s) could not be updated', { n: failed }) : undefined;
      console.log('adblock: ' + (opts.scheduled ? 'scheduled' : 'manual') + ' list update: ' +
                  refreshed + ' updated, ' + failed + ' failed' + (changed ? '' : ', unchanged'));
      saveAndApply(st, function (r) {
        if (!r.ok && !errMsg) errMsg = r.error;
        cb({
          ok: r.ok && failed === 0,
          error: errMsg,
          refreshed: refreshed,
          failed: failed,
          changed: changed,
          skipped: 0
        });
      }, { skipped: 0 }, !changed);
      return;
    }
    var target = targets[idx];
    fetchAndParse(target.url, function (err, parsed) {
      var stamp = nowIso();
      if (err) {
        failed++;
        updates.push({ id: target.id, stamp: stamp, err: err });
      } else {
        refreshed++;
        updates.push({ id: target.id, stamp: stamp, parsed: parsed });
      }
      step(idx + 1);
    });
  }
  step(0);
}

function setCustomHosts(opts, cb) {
  opts = opts || {};
  if (opts.clear) {
    try {
      if (fs.existsSync(customFile)) fs.unlinkSync(customFile);
    } catch (e) {
      return failReply(msg('srv.adblock.custom.saveFailed', 'could not save your hosts list: {error}', { error: e.message }), cb);
    }
    invalidate();
    console.log('adblock: hosts list removed');
    return onTableChange(function (err) { cb({ ok: !err, error: err || undefined, skipped: 0 }); });
  }

  var kept = readState();
  switch (opts.action) {
    case 'addSource':       return handleAddSource(opts, cb);
    case 'toggleSource':    return handleToggleSource(opts, kept, cb);
    case 'renameSource':    return handleRenameSource(opts, kept, cb);
    case 'removeSource':    return handleRemoveSource(opts, kept, cb);
    case 'refreshSource':   return handleRefreshSource(opts, kept, cb);
    case 'refreshAll':      return refreshAll({ scheduled: false }, cb);
    case 'setSchedule':     return handleSetSchedule(opts, kept, cb);
    case 'addWhitelist':    return handleAddWhitelist(opts, kept, cb);
    case 'removeWhitelist': return handleRemoveWhitelist(opts, kept, cb);
    case 'clearWhitelist':  return handleClearWhitelist(kept, cb);
    case 'clearFile':       return handleClearFile(kept, cb);
    case 'toggleFile':      return handleToggleFile(opts, kept, cb);
  }

  if (typeof opts.text === 'string') return handleUpload(opts, kept, cb);

  if (typeof opts.enabled === 'boolean' && opts.mode === undefined) {
    if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
    var stToggle = cloneState(kept);
    stToggle.enabled = opts.enabled;
    console.log('adblock: hosts list ' + (stToggle.enabled ? 'on' : 'off'));
    return saveAndApply(stToggle, cb, { skipped: 0 });
  }
  if (opts.mode !== 'add' && opts.mode !== 'replace') {
    return failReply(msg('srv.adblock.custom.badMode', 'mode must be add or replace'), cb);
  }
  if (!kept) return failReply(msg('srv.adblock.custom.none', 'no hosts list has been uploaded'), cb);
  var stMode = cloneState(kept);
  stMode.mode = opts.mode;
  if (typeof opts.enabled === 'boolean') stMode.enabled = opts.enabled;
  console.log('adblock: hosts list kept, ' + (stMode.mode === 'add' ? 'with' : 'instead of') + ' the built-in list, ' + (stMode.enabled ? 'on' : 'off'));
  return saveAndApply(stMode, cb, { skipped: 0 });
}

function setMaxNames(v, cb) {
  cb = cb || function () {};
  var n = parseMaxNames(v);
  if (n === null) return cb({ ok: false, error: msg('srv.adblock.badMaxNames', 'invalid blocklist limit') });
  var apply = function () {
    config.adblock = config.adblock || {};
    config.adblock.maxNames = n;
    invalidateMerged();
    var c = customHosts();
    if (!c || !c.enabled) return cb({ ok: true, maxNames: n, maxBytes: maxBytes() });
    onTableChange(function (err) {
      cb({ ok: !err, error: err || undefined, maxNames: n, maxBytes: maxBytes() });
    });
  };
  if (!writeSettingsFn) return apply();
  writeSettingsFn({ adblock: { maxNames: n } }, function (err) {
    if (err) return cb({ ok: false, error: msg('srv.saveSettingFailed', 'could not save the setting: {error}', { error: err.message }) });
    apply();
  });
}

function isDue(now) {
  var st = readState();
  if (!st || !st.enabled || st.schedule === 'off') return false;
  if (isActiveFn && !isActiveFn()) return false;
  if (now < CLOCK_FLOOR_MS) return false;
  var enabledSources = [];
  for (var i = 0; i < st.sources.length; i++) {
    if (st.sources[i].enabled) enabledSources.push(st.sources[i]);
  }
  if (!enabledSources.length) return false;
  var interval = st.schedule === 'weekly' ? WEEK_MS : DAY_MS;
  var ref = st.lastRefresh ? Date.parse(st.lastRefresh) : NaN;
  if (isNaN(ref)) {
    var oldest = Infinity;
    for (var j = 0; j < enabledSources.length; j++) {
      var u = enabledSources[j].updated ? Date.parse(enabledSources[j].updated) : 0;
      if (!isNaN(u) && u < oldest) oldest = u;
    }
    ref = oldest === Infinity ? 0 : oldest;
  }
  return now - ref >= interval;
}

function runScheduledIfDue(cb) {
  if (refreshing || !isDue(nowFn())) {
    if (cb) cb(false);
    return;
  }
  refreshAll({ scheduled: true }, function () {
    if (cb) cb(true);
  });
}

function startScheduler() {
  stopScheduler();
  firstTimer = setTimeout(function () {
    firstTimer = null;
    runScheduledIfDue();
  }, firstCheckMs);
  if (firstTimer && firstTimer.unref) firstTimer.unref();
  everyTimer = setInterval(function () {
    runScheduledIfDue();
  }, checkEveryMs);
  if (everyTimer && everyTimer.unref) everyTimer.unref();
}

function stopScheduler() {
  if (firstTimer) { clearTimeout(firstTimer); firstTimer = null; }
  if (everyTimer) { clearInterval(everyTimer); everyTimer = null; }
  if (wakeTimer) { clearTimeout(wakeTimer); wakeTimer = null; }
}

function checkScheduledRefresh(delayMs) {
  if (wakeTimer) clearTimeout(wakeTimer);
  var wait = typeof delayMs === 'number' ? delayMs : wakeDelayMs;
  wakeTimer = setTimeout(function () {
    wakeTimer = null;
    runScheduledIfDue();
  }, wait);
  if (wakeTimer && wakeTimer.unref) wakeTimer.unref();
}

function backupData() {
  var st = readState();
  if (!st) return null;
  if (st.file && !st.sources.length && !st.whitelist.length && st.schedule === 'daily' && st.file.enabled !== false) {
    return { mode: st.mode, names: st.file.names, enabled: st.enabled };
  }
  return {
    mode: st.mode,
    enabled: st.enabled,
    schedule: st.schedule,
    names: st.file ? st.file.names : [],
    file: st.file ? st.file.name : null,
    fileEnabled: st.file ? st.file.enabled : true,
    sources: st.sources.map(function (s) {
      return { url: s.url, name: s.name || '', enabled: !!s.enabled };
    }),
    whitelist: st.whitelist.slice()
  };
}

function restoreBackup(v, cb) {
  if (!v) return setCustomHosts({ clear: true }, cb);
  var existing = readState();
  var existingByUrl = Object.create(null);
  if (existing) {
    for (var i = 0; i < existing.sources.length; i++) {
      existingByUrl[existing.sources[i].url] = existing.sources[i];
    }
  }
  var st = emptyState(v.mode);
  st.enabled = v.enabled !== false;
  st.schedule = SCHEDULES[v.schedule] ? v.schedule : 'daily';
  var fileNames = cleanNameList(v.names);
  if (fileNames.length) {
    st.file = {
      name: cleanText(v.file, 120),
      names: fileNames,
      updated: nowIso(),
      enabled: v.fileEnabled !== false
    };
  }
  var needsRefresh = false;
  var seenUrls = Object.create(null);
  if (Array.isArray(v.sources)) {
    for (var j = 0; j < v.sources.length && st.sources.length < MAX_SOURCES; j++) {
      var rawSrc = v.sources[j];
      var check = validateSourceUrl(rawSrc && rawSrc.url);
      if (check.error || seenUrls[check.url]) continue;
      seenUrls[check.url] = 1;
      var prev = existingByUrl[check.url];
      var enabled = !rawSrc || rawSrc.enabled !== false;
      var srcObj = {
        id: prev ? prev.id : crypto.randomBytes(4).toString('hex'),
        url: check.url,
        name: cleanText(rawSrc && rawSrc.name, MAX_LABEL),
        enabled: enabled,
        names: prev ? prev.names : [],
        skipped: prev ? prev.skipped : 0,
        updated: prev ? prev.updated : null,
        lastAttempt: prev ? prev.lastAttempt : null,
        error: null
      };
      if (enabled && !srcObj.names.length) needsRefresh = true;
      st.sources.push(srcObj);
    }
  }
  st.whitelist = cleanNameList(v.whitelist).slice(0, MAX_WHITELIST);
  saveAndApply(st, function (r) {
    cb(r);
    if (r.ok && needsRefresh) {
      setTimeout(function () { refreshAll({ scheduled: true }); }, 0);
    }
  }, { skipped: 0 });
}

function isValidBackup(v) {
  if (v === null) return true;
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  if (v.mode !== 'add' && v.mode !== 'replace') return false;
  if (typeof v.enabled !== 'boolean') return false;
  if (v.schedule !== undefined && !SCHEDULES[v.schedule]) return false;
  if (v.file !== undefined && v.file !== null && typeof v.file !== 'string') return false;
  if (v.fileEnabled !== undefined && typeof v.fileEnabled !== 'boolean') return false;
  if (!Array.isArray(v.names)) return false;
  if (!v.names.every(function (n) { return typeof n === 'string' && n.length <= 253; })) return false;
  if (v.sources !== undefined) {
    if (!Array.isArray(v.sources) || v.sources.length > MAX_SOURCES) return false;
    for (var i = 0; i < v.sources.length; i++) {
      var s = v.sources[i];
      if (!s || typeof s !== 'object' || !iptvParse.safeDerivedUrl(s.url, false)) return false;
      if (s.name !== undefined && typeof s.name !== 'string') return false;
      if (s.enabled !== undefined && typeof s.enabled !== 'boolean') return false;
    }
  }
  if (v.whitelist !== undefined) {
    if (!Array.isArray(v.whitelist) || v.whitelist.length > MAX_WHITELIST) return false;
    for (var j = 0; j < v.whitelist.length; j++) {
      if (typeof v.whitelist[j] !== 'string' || !parseDomain(v.whitelist[j])) return false;
    }
  }
  var hasSources = Array.isArray(v.sources) && v.sources.length > 0;
  var hasWhitelist = Array.isArray(v.whitelist) && v.whitelist.length > 0;
  return v.names.length > 0 || hasSources || hasWhitelist;
}

module.exports = {
  init: init,
  DEFAULT_MAX_NAMES: DEFAULT_MAX_NAMES,
  ALLOWED_MAX_NAMES: ALLOWED_MAX_NAMES,
  MAX_SOURCES: MAX_SOURCES,
  MAX_WHITELIST: MAX_WHITELIST,
  isMaxNames: isMaxNames,
  parseMaxNames: parseMaxNames,
  maxNamesFor: maxNamesFor,
  maxNames: maxNames,
  maxBytesFor: maxBytesFor,
  maxBytes: maxBytes,
  setMaxNames: setMaxNames,
  parseDomain: parseDomain,
  parseCustomHosts: parseCustomHosts,
  customHosts: customHosts,
  buildSummary: buildSummary,
  setCustomHosts: setCustomHosts,
  refreshAll: refreshAll,
  isDue: isDue,
  startScheduler: startScheduler,
  stopScheduler: stopScheduler,
  checkScheduledRefresh: checkScheduledRefresh,
  backupData: backupData,
  restoreBackup: restoreBackup,
  isValidBackup: isValidBackup,
  _invalidate: invalidate
};
