/*
 * Case: First Shift (tutorial) — Midnight Drip Coffee Co.
 * A tiny, guided case that teaches the console itself: filtering, stats,
 * wildcards, pivoting on time, sorting, and pinning evidence.
 *
 * Sources: auth, process, dns, network
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;
  const { rng, T, eventLog } = HUNT.util;

  const DATE = '2026-12-01';
  const ORG = 'Midnight Drip Coffee Co.';

  function build() {
    const { rnd, pick, between } = rng(1201);
    const log = eventLog();
    const add = log.add;

    const USERS = ['a.bell', 'b.cobb', 'c.dunn', 'd.eads', 'm.owen', 'e.fite', 'k.dodd', 'r.lusk'];
    const PCS = USERS.map((user, i) => ({ user, host: 'PC-0' + (i + 1), ip: '10.30.1.' + (11 + i) }));
    const DC = { host: 'SRV-DC01', ip: '10.30.0.10' };
    const BAD = { domain: 'files-invoice-share.com', ip: '203.0.113.140' };

    const auth = (sec, host, user, event_id, logon_type, src_ip, result) => add(sec, 'auth', { host, user, event_id, logon_type, src_ip, result });
    const proc = (sec, w, process, parent, cmd) => add(sec, 'process', { host: w.host, user: w.user, process, parent, cmd, pid: between(1200, 14000) });
    const dns = (sec, w, query, answer) => add(sec, 'dns', { host: w.host, src_ip: w.ip, query, qtype: 'A', answer });
    const net = (sec, w, dest_ip, dest_port, process, bytes_out, bytes_in) =>
      add(sec, 'network', { host: w.host, src_ip: w.ip, dest_ip, dest_port, proto: dest_port === 80 ? 'http' : 'https', process, bytes_out, bytes_in });

    const SITES = [
      ['outlook.office365.com', '52.96.88.18', 'OUTLOOK.EXE'], ['www.google.com', '142.250.190.68', 'chrome.exe'],
      ['squareup.com', '74.122.190.1', 'chrome.exe'], ['www.sysco.com', '23.62.4.20', 'chrome.exe'],
      ['weather.com', '23.52.81.12', 'chrome.exe'], ['www.instagram.com', '157.240.22.174', 'chrome.exe'],
      ['teams.microsoft.com', '52.113.194.132', 'ms-teams.exe'],
    ];
    const FAILS = { 'k.dodd': 7, 'c.dunn': 2, 'a.bell': 1 };
    const OFF = 'C:\\Program Files\\Microsoft Office\\root\\Office16\\';

    PCS.forEach((w) => {
      const start = T(7, 30) + between(0, 50 * 60);
      for (let k = 0; k < (FAILS[w.user] || 0); k++) auth(start - 300 + k * 30, w.host, w.user, 4625, 2, '-', 'failure');
      auth(start, w.host, w.user, 4624, 2, '-', 'success');
      auth(start + 2, DC.host, w.user, 4624, 3, w.ip, 'success');
      proc(start + 5, w, 'explorer.exe', 'userinit.exe', 'C:\\Windows\\explorer.exe');
      proc(start + 30, w, 'OUTLOOK.EXE', 'explorer.exe', `"${OFF}OUTLOOK.EXE"`);
      proc(start + 60, w, 'chrome.exe', 'explorer.exe', '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"');
      for (let c = start + 120; c < T(16, 30); c += between(900, 2400)) {
        const s = pick(SITES);
        dns(c, w, s[0], s[1]);
        net(c + 1, w, s[1], 443, s[2], between(600, 9000), between(4000, 400000));
        if (rnd() < 0.15) proc(c + 20, w, 'EXCEL.EXE', 'explorer.exe', `"${OFF}EXCEL.EXE" "C:\\Users\\${w.user}\\Documents\\${pick(['Bean Orders.xlsx', 'Shift Schedule.xlsx', 'Inventory.xlsx'])}"`);
      }
    });

    // m.owen downloads a fake "invoice viewer" and runs it
    const v = PCS[4];
    dns(T(10, 41, 48), v, BAD.domain, BAD.ip);
    net(T(10, 41, 50), v, BAD.ip, 443, 'chrome.exe', 1840, 3355443);
    proc(T(10, 42, 30), v, 'InvoiceViewer.exe', 'explorer.exe', '"C:\\Users\\m.owen\\AppData\\Local\\Temp\\InvoiceViewer.exe"');
    proc(T(10, 43, 12), v, 'cmd.exe', 'InvoiceViewer.exe', 'cmd.exe /c dir C:\\Users\\m.owen\\Documents /s /b');
    net(T(10, 44, 5), v, BAD.ip, 443, 'InvoiceViewer.exe', 96468992, 22016);

    return log.finish();
  }

  HUNT.registerCase({
    id: 'MDC-2026-1201',
    slug: 'first-shift',
    title: 'First Shift',
    org: ORG,
    DATE,
    difficulty: 'Tutorial',
    tutorial: true,
    est: '10–15 min',
    tagline: 'Your first day at the SOC. A short guided case that teaches you how to use the console before the real ones.',
    learn: [
      'Filter events by source and field',
      'Summarize with stats',
      'Search with wildcards',
      'Pivot to what happened around an event',
      'Sort to find the biggest numbers',
      'Pin evidence into a timeline',
    ],
    sources: ['auth', 'process', 'dns', 'network'],
    briefing:
      'Monday, Dec 1. Welcome to your first shift. A barista at Midnight Drip Coffee says her laptop "flashed a black window" after she opened an invoice this morning. ' +
      'Every objective tells you exactly how to find the answer, and hints are free here. Learn the moves, then take on a real case.',
    placeholder: 'source=auth result=failure   |   press Enter to run',
    examples: [
      ['source=auth', 'Every logon event. The count shows under the search bar.'],
      ['source=auth | stats count by user', 'A pipe ( | ) summarizes what you found.'],
      ['source=dns | top query', 'The most common websites looked up today.'],
    ],
    fields: {
      auth: 'host, user, event_id (4624 ok · 4625 fail), logon_type (2 local · 3 network), src_ip, result',
      process: 'host, user, process, parent, cmd, pid',
      dns: 'host, src_ip, query, answer',
      network: 'host, src_ip, dest_ip, dest_port, proto, process, bytes_out, bytes_in',
    },
    build,
    QUESTIONS: [
      {
        id: 'q1', title: 'Filter the logs', norm: 'num', hash: '65ddea06',
        prompt: 'How many failed logons were there today?',
        hint: 'Type source=auth result=failure in the search bar and press Enter. Each field=value narrows the results. The number of matching events appears just under the search bar.',
        mitre: 'Skill: filtering',
        explain: 'Every search starts by narrowing down: pick the log source, then add field=value filters. Terms side by side are ANDed together.',
      },
      {
        id: 'q2', title: 'Count with stats', norm: 'user', hash: 'd7ac2464',
        prompt: 'Which user had the most failed logons?',
        hint: 'Add a pipe to summarize: source=auth result=failure | stats count by user . The biggest count is listed first.',
        mitre: 'Skill: stats',
        explain: 'k.dodd failed 7 times in a row, then logged in. One user, one computer, then success usually means a forgotten password, not an attack. Context matters.',
      },
      {
        id: 'q3', title: 'Wildcards', norm: 'file', hash: 'a535f394',
        prompt: 'Something ran from a Temp folder, where real apps rarely live. What was the program called?',
        hint: 'A * matches anything, so this finds Temp anywhere in a command line: source=process cmd="*Temp*" . Put quotes around values with symbols or spaces.',
        mitre: 'Skill: wildcards',
        explain: 'Malware often runs from Temp, Downloads or AppData because users can write there without admin rights. Wildcard searches on command lines catch that fast.',
      },
      {
        id: 'q4', title: 'Pivot on time', norm: 'domain', hash: '36ff4f62',
        prompt: 'Where did that program come from? Find the website it was downloaded from.',
        hint: 'Click the InvoiceViewer.exe event to expand it, then press "Show ±2 min for PC-05". Look at the DNS lookup (source dns) just before the program ran.',
        mitre: 'Skill: pivoting',
        explain: 'Looking at everything a host did just before and after an event is called pivoting. It is how you turn one clue into a story.',
      },
      {
        id: 'q5', title: 'Sort the results', norm: 'host', hash: 'd2e92d6a',
        prompt: 'Which computer sent the most data out of the network today?',
        hint: 'Add up bytes sent per host, then sort with the biggest first: source=network | stats sum(bytes_out) by host | sort -sum(bytes_out)',
        mitre: 'Skill: sorting',
        explain: 'PC-05 sent about 92 MB out, far more than anyone else. Big outbound transfers to unknown sites are a classic sign of data theft.',
      },
      {
        id: 'q6', title: 'Build a timeline', norm: 'time', hash: 'ae6751ed',
        prompt: 'Pin the DNS lookup, the download, the program starting and the upload as evidence (expand each event and press "Pin as evidence"). At what time did the upload start? (HH:MM)',
        hint: 'Show everything between PC-05 and the bad site: source=network host=PC-05 dest_ip=203.0.113.140 . Then open the Evidence tab to see your timeline and copy it as notes.',
        mitre: 'Skill: timelines',
        explain: 'You just did a real investigation: lookup, download, execution, then exfiltration. Pinned evidence becomes the timeline in your incident report. Ready for Push Fatigue?',
      },
    ],
    REPORT_FACTS: [
      { label: 'Names the affected computer or user', any: ['pc-05', 'm.owen'] },
      { label: 'Names the malicious website', any: ['files-invoice-share', '203.0.113.140'] },
      { label: 'Says what program ran', any: ['invoiceviewer'] },
      { label: 'Says data was uploaded out', any: ['upload', 'exfil', 'sent out', 'stole', 'stolen'] },
    ],
    CHAIN: [
      ['10:41', 'PC-05 looks up files-invoice-share.com and downloads a file', 'q4'],
      ['10:42', 'InvoiceViewer.exe runs from the Temp folder', 'q3'],
      ['10:43', 'It lists every file in m.owen\'s Documents folder', null, 'T1083 · File and Directory Discovery'],
      ['10:44', 'About 92 MB uploaded to the same site', 'q6'],
    ],
    response: [
      'Disconnect PC-05 from the network and reset m.owen\'s password.',
      'Block files-invoice-share.com and 203.0.113.140.',
      'Find out what was in the Documents folder and whether any of it is sensitive.',
    ],
  });
})(typeof window !== 'undefined' ? window : globalThis);
