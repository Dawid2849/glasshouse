/**
 * test/test-adblock-lists.js - Unit tests for online ad blocklists, Adblock
 * syntax parsing, whitelist exemptions, limits, scheduling, and backups.
 */
'use strict';

var assert = require('assert');
var fs = require('fs');
var os = require('os');
var path = require('path');

var adblockLists = require('../server/lib/adblock-lists');
var privacy = require('../server/lib/privacy');

console.log('Running test-adblock-lists.js ...');

var tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'glasshouse-adblock-'));
var customFile = path.join(tmpDir, 'adblock_custom.json');
var fakeNow = Date.UTC(2027, 0, 2, 12, 0, 0);
var config = { adblock: { maxNames: 50000 } };
var responses = {};
var fetchCalls = [];
var tableWrites = 0;

function fakeFetch(url, outFile, maxBytes, cb) {
  fetchCalls.push({ url: url, maxBytes: maxBytes });
  var resp = responses[url];
  process.nextTick(function () {
    if (!resp) return cb(new Error('404 not mocked: ' + url));
    if (resp instanceof Error) return cb(resp);
    var body = String(resp);
    if (Buffer.byteLength(body, 'utf8') > maxBytes) {
      var err = new Error('the file is over limit');
      err.tooBig = true;
      return cb(err);
    }
    fs.writeFileSync(outFile, body, 'utf8');
    cb(null);
  });
}

function reset(extra) {
  try { fs.unlinkSync(customFile); } catch (e) {}
  responses = {};
  fetchCalls = [];
  tableWrites = 0;
  fakeNow = Date.UTC(2027, 0, 2, 12, 0, 0);
  config = { adblock: { maxNames: 50000 } };
  var opts = {
    file: customFile,
    tmpDir: tmpDir,
    config: config,
    fetchFile: fakeFetch,
    now: function () { return fakeNow; },
    onTableChange: function (cb) { tableWrites++; cb(null); },
    isActive: function () { return true; },
    writeSettings: function (patch, cb) { cb(null); }
  };
  for (var k in extra || {}) opts[k] = extra[k];
  adblockLists.init(opts);
}

function call(opts) {
  return new Promise(function (resolve) {
    adblockLists.setCustomHosts(opts, resolve);
  });
}

function cleanup() {
  adblockLists.stopScheduler();
  try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch (e) {}
}

function run(tests) {
  var i = 0;
  function next() {
    if (i >= tests.length) {
      cleanup();
      console.log('All ' + tests.length + ' adblock-lists tests passed.');
      return;
    }
    var pair = tests[i++];
    Promise.resolve().then(pair[1]).then(function () {
      console.log('  ✓ ' + pair[0]);
      next();
    }, function (err) {
      cleanup();
      console.error('  ✗ ' + pair[0]);
      console.error(err.stack || err);
      process.exit(1);
    });
  }
  next();
}

run([
  ['parses hosts, plain domains, Adblock domain rules, and skips cosmetic/modifier/redirect lines', function () {
    var input = [
      '! Adblock comment',
      '[Adblock Plus 2.0]',
      '# Hosts comment',
      '###header',
      '##.banner-ad',
      'example.org##.ad-box',
      'example.net#@#.ad-box',
      'example.info#?#.ad-box',
      '0.0.0.0 ads.example.com track.example.com # inline comment',
      '127.0.0.1 localhost',
      '::1 ip6-localhost',
      ':: v6.example.com',
      '192.168.1.50 nas.local.test',
      'plain.example.com.',
      '||blocked.example.com^',
      '||important.example.com^$important',
      '||allmod.example.com^$all,document',
      '||exempt.example.com^',
      '@@||exempt.example.com^',
      '@@||exempt2.example.com^$important',
      '||path.example.com/ads.js',
      '||*.wild.example.com^',
      '||mod.example.com^$third-party',
      '||singlelabel^',
      '||bad!host.example.com^',
      'not a domain line',
      'plain.example.com'
    ].join('\n');
    var p = adblockLists.parseCustomHosts(input);
    assert.deepStrictEqual(p.names, [
      'ads.example.com',
      'track.example.com',
      'v6.example.com',
      'plain.example.com',
      'blocked.example.com',
      'important.example.com',
      'allmod.example.com'
    ]);
    assert.strictEqual(p.skipped, 10, 'cosmetic (3), redirect (1), path/wild/mod/single/bad (5), prose (1)');
  }],

  ['rejects invalid, credentialed, loopback, duplicate, and excess source URLs', function () {
    reset();
    return call({ action: 'addSource', url: 'ftp://example.com/list.txt' }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ action: 'addSource', url: 'https://user:pass@example.com/list.txt' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ action: 'addSource', url: 'http://127.0.0.1/list.txt' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ action: 'addSource', url: 'http://localhost/list.txt' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ action: 'addSource', url: 'http://[::1]/list.txt' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ action: 'addSource', url: 'https://example.com/a list.txt' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      responses['https://example.com/one.txt'] = 'a.example.com\n';
      return call({ action: 'addSource', url: 'https://example.com/one.txt', name: 'One' });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      return call({ action: 'addSource', url: 'https://example.com/one.txt', name: 'Dup' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      assert.strictEqual(adblockLists.customHosts().sources.length, 1);
    });
  }],

  ['adds, toggles, renames, refreshes, preserves old data on failure, and removes online sources', function () {
    reset();
    var u1 = 'https://lists.example.com/one.txt';
    var u2 = 'https://lists.example.com/two.txt';
    responses[u1] = 'one.example.com\n';
    responses[u2] = 'two.example.com\n';
    var id1;
    return call({ action: 'addSource', url: u1, name: 'List 1' }).then(function (r) {
      assert.strictEqual(r.ok, true);
      id1 = r.source.id;
      assert.strictEqual(tableWrites, 1);
      assert.deepStrictEqual(adblockLists.customHosts().names, ['one.example.com']);
      return call({ action: 'addSource', url: u2, name: 'List 2' });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(adblockLists.customHosts().names.length, 2);
      return call({ action: 'renameSource', id: id1, name: 'Renamed' });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(adblockLists.customHosts().sources[0].name, 'Renamed');
      assert.strictEqual(tableWrites, 2, 'rename does not rewrite hosts table');
      return call({ action: 'toggleSource', id: id1, enabled: false });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.deepStrictEqual(adblockLists.customHosts().names, ['two.example.com']);
      return call({ action: 'toggleSource', id: id1, enabled: true });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      // Unchanged refresh skips hosts table write.
      return call({ action: 'refreshSource', id: id1 });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(r.changed, false);
      assert.strictEqual(tableWrites, 4);
      // Failed refresh keeps old names and records error.
      responses[u1] = new Error('network down');
      return call({ action: 'refreshSource', id: id1 });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      var c = adblockLists.customHosts();
      assert.strictEqual(c.sources[0].error, 'network down');
      assert.strictEqual(c.sources[0].count, 1);
      assert.ok(c.names.indexOf('one.example.com') !== -1, 'old names stay active');
      // RefreshAll updates working source and leaves failing source intact.
      responses[u2] = 'two.example.com\ntwo-b.example.com\n';
      return call({ action: 'refreshAll' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      assert.strictEqual(r.refreshed, 1);
      assert.strictEqual(r.failed, 1);
      assert.strictEqual(r.changed, true);
      assert.strictEqual(adblockLists.customHosts().names.length, 3);
      return call({ action: 'removeSource', id: id1 });
    }).then(function () {
      var id2 = adblockLists.customHosts().sources[0].id;
      return call({ action: 'removeSource', id: id2 });
    }).then(function () {
      assert.strictEqual(adblockLists.customHosts(), null);
      assert.strictEqual(fs.existsSync(customFile), false, 'empty state removes file');
    });
  }],

  ['merges local file with online sources independently and handles clearFile/toggleFile', function () {
    reset();
    var u = 'https://lists.example.com/ad.txt';
    responses[u] = 'shared.example.com\nonline.example.com\n';
    return call({ mode: 'add', text: 'local.example.com\nshared.example.com\n', file: 'local.txt' }).then(function (r) {
      assert.strictEqual(r.ok, true);
      return call({ action: 'addSource', url: u, name: 'Online' });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.deepStrictEqual(adblockLists.customHosts().names, [
        'local.example.com', 'shared.example.com', 'online.example.com'
      ]);
      return call({ action: 'toggleFile', enabled: false });
    }).then(function () {
      assert.deepStrictEqual(adblockLists.customHosts().names, ['shared.example.com', 'online.example.com']);
      assert.strictEqual(adblockLists.customHosts().localFile.enabled, false);
      return call({ action: 'clearFile' });
    }).then(function () {
      assert.strictEqual(adblockLists.customHosts().localFile, null);
      assert.strictEqual(adblockLists.customHosts().sources.length, 1);
    });
  }],

  ['whitelist exempts domains from both custom lists and built-in Glasshouse list', function () {
    reset();
    privacy.init({
      customFile: customFile,
      tmpDir: tmpDir,
      config: config,
      fetchFile: fakeFetch,
      now: function () { return fakeNow; }
    });
    var builtIn = privacy.ownBlockList('ads')[0];
    return call({ action: 'addWhitelist', domains: builtIn + ', custom.example.com' }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(privacy.adBlockList('ads').indexOf(builtIn), -1, 'built-in host exempted');
      return call({ action: 'addWhitelist', domains: 'not a host!' });
    }).then(function (r) {
      assert.strictEqual(r.ok, false);
      return call({ mode: 'replace', text: 'custom.example.com\nother.example.com\n', file: 'f.txt' });
    }).then(function () {
      assert.deepStrictEqual(privacy.adBlockList('ads'), ['other.example.com']);
      // Turning off master switch restores built-in host.
      return call({ enabled: false });
    }).then(function () {
      assert.ok(privacy.adBlockList('ads').indexOf(builtIn) !== -1);
      return call({ action: 'clearWhitelist' });
    }).then(function () {
      assert.strictEqual(adblockLists.customHosts().whitelist.length, 0);
      return call({ clear: true });
    });
  }],

  ['enforces configurable limits and caps merged output when lowered', function () {
    reset();
    assert.strictEqual(adblockLists.maxNames(), 50000);
    assert.strictEqual(adblockLists.maxBytes(), 5 * 1024 * 1024);
    var big = [];
    for (var i = 0; i < 10500; i++) big.push('h' + i + '.example.com');
    return call({ mode: 'add', text: big.join('\n'), file: 'big.txt' }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(adblockLists.customHosts().names.length, 10500);
      return new Promise(function (resolve) {
        adblockLists.setMaxNames(12345, function (res) {
          assert.strictEqual(res.ok, false, 'non-preset refused');
          adblockLists.setMaxNames(10000, resolve);
        });
      });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(adblockLists.maxBytes(), 1024 * 1024);
      var c = adblockLists.customHosts();
      assert.strictEqual(c.names.length, 10000);
      assert.strictEqual(c.totalRaw, 10500);
      assert.strictEqual(c.overLimit, true);
      return new Promise(function (resolve) { adblockLists.setMaxNames(50000, resolve); });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      assert.strictEqual(adblockLists.customHosts().names.length, 10500);
      assert.strictEqual(adblockLists.customHosts().overLimit, false);
    });
  }],

  ['migrates legacy v1 adblock_custom.json cleanly on read', function () {
    reset();
    fs.writeFileSync(customFile, JSON.stringify({
      mode: 'replace',
      names: ['legacy.example.com'],
      enabled: true,
      file: 'old.hosts',
      updated: '2026-11-01T00:00:00.000Z'
    }), 'utf8');
    adblockLists._invalidate();
    var c = adblockLists.customHosts();
    assert.strictEqual(c.mode, 'replace');
    assert.strictEqual(c.localFile.name, 'old.hosts');
    assert.deepStrictEqual(c.names, ['legacy.example.com']);
    assert.strictEqual(c.schedule, 'daily');
    assert.deepStrictEqual(c.sources, []);
    assert.deepStrictEqual(c.whitelist, []);
  }],

  ['scheduler respects off/daily/weekly, clock floor, and active state', function () {
    var active = true;
    reset({ isActive: function () { return active; } });
    var u = 'https://lists.example.com/sched.txt';
    responses[u] = 's1.example.com\n';
    return call({ action: 'addSource', url: u, name: 'Sched', schedule: 'weekly' }).then(function () {
      assert.strictEqual(adblockLists.customHosts().schedule, 'weekly', 'initial schedule kept');
      assert.strictEqual(adblockLists.isDue(fakeNow), false);
      assert.strictEqual(adblockLists.isDue(fakeNow + 24 * 3600 * 1000), false, 'not due after 1 day on weekly');
      assert.strictEqual(adblockLists.isDue(fakeNow + 7 * 24 * 3600 * 1000), true, 'due after 7 days on weekly');
      return call({ action: 'setSchedule', schedule: 'daily' });
    }).then(function () {
      assert.strictEqual(adblockLists.isDue(fakeNow), false);
      assert.strictEqual(adblockLists.isDue(fakeNow + 24 * 3600 * 1000), true, 'due after 1 day');
      assert.strictEqual(adblockLists.isDue(Date.UTC(2025, 0, 1)), false, 'clock before 2026');
      active = false;
      assert.strictEqual(adblockLists.isDue(fakeNow + 24 * 3600 * 1000), false, 'skipped when blocker off');
      active = true;
      return call({ action: 'setSchedule', schedule: 'weekly' });
    }).then(function () {
      assert.strictEqual(adblockLists.isDue(fakeNow + 24 * 3600 * 1000), false);
      assert.strictEqual(adblockLists.isDue(fakeNow + 7 * 24 * 3600 * 1000), true, 'due after 7 days');
      return call({ action: 'setSchedule', schedule: 'off' });
    }).then(function () {
      assert.strictEqual(adblockLists.isDue(fakeNow + 30 * 24 * 3600 * 1000), false);
    });
  }],

  ['backup omits fetched online domains and restores URL metadata + whitelist + schedule', function () {
    reset();
    var u = 'https://lists.example.com/bk.txt';
    responses[u] = 'bk1.example.com\nbk2.example.com\n';
    return call({ mode: 'add', text: 'loc.example.com\n', file: 'loc.txt' }).then(function () {
      return call({ action: 'addSource', url: u, name: 'BK' });
    }).then(function () {
      return call({ action: 'addWhitelist', domains: 'safe.example.com' });
    }).then(function () {
      return call({ action: 'setSchedule', schedule: 'weekly' });
    }).then(function () {
      var data = adblockLists.backupData();
      assert.strictEqual(adblockLists.isValidBackup(data), true);
      assert.strictEqual(data.schedule, 'weekly');
      assert.deepStrictEqual(data.names, ['loc.example.com']);
      assert.deepStrictEqual(data.sources, [{ url: u, name: 'BK', enabled: true }]);
      assert.strictEqual(data.sources[0].names, undefined, 'fetched domains not stored in backup');
      assert.deepStrictEqual(data.whitelist, ['safe.example.com']);
      fs.unlinkSync(customFile);
      adblockLists._invalidate();
      return new Promise(function (resolve) {
        adblockLists.restoreBackup(data, resolve);
      });
    }).then(function (r) {
      assert.strictEqual(r.ok, true);
      var c = adblockLists.customHosts();
      assert.strictEqual(c.schedule, 'weekly');
      assert.deepStrictEqual(c.whitelist, ['safe.example.com']);
      assert.strictEqual(c.sources.length, 1);
      assert.strictEqual(c.sources[0].url, u);
      // Wait for background refresh kicked off by restore.
      return new Promise(function (resolve) { setTimeout(resolve, 30); });
    }).then(function () {
      assert.ok(adblockLists.customHosts().names.indexOf('bk1.example.com') !== -1);
    });
  }]
]);
