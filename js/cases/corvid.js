/*
 * Case: Two Weeks' Notice — Corvid Aero Components
 * Insider threat, no malware: an engineer resigns, then after hours copies
 * design files, zips them, and takes them out by USB, personal cloud and email.
 *
 * Sources: file (file server + endpoint), usb, proxy, email
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;
  const { rng, T, eventLog } = HUNT.util;

  const DATE = '2026-06-12';
  const ORG = 'Corvid Aero Components';

  function build() {
    const { rnd, pick, between } = rng(61226);
    const log = eventLog();
    const add = log.add;
    const DOM = 'corvidaero.com';

    const USERS = ['a.brennan', 'c.mwangi', 'd.kowalski', 'e.santos', 'g.halvorsen', 'h.osei', 'j.whitlock', 'l.moreau', 'n.patel', 'r.haskins', 's.oyelaran', 't.lindgren'];
    const WS = Object.fromEntries(USERS.map((u, i) => [u, { host: 'ENG-' + String(i + 1).padStart(2, '0'), ip: '10.60.2.' + (20 + i) }]));
    const PROGRAMS = { 'K9-Actuator': ['r.haskins', 'c.mwangi', 'e.santos'], 'R2-Bracket': ['a.brennan', 'h.osei'], 'V7-Housing': ['d.kowalski', 'l.moreau', 'n.patel'], 'X4-Manifold': ['g.halvorsen', 't.lindgren', 'j.whitlock'] };
    const programOf = (u) => Object.keys(PROGRAMS).find((p) => PROGRAMS[p].includes(u)) || 'R2-Bracket';
    const KINDS = [['Rev', 'step'], ['Drawing', 'pdf'], ['Assembly', 'sldasm'], ['Part', 'sldprt'], ['TestData', 'xlsx'], ['FEA', 'pdf']];
    const fname = (p) => { const [k, x] = pick(KINDS); return `\\\\FS01\\Engineering\\Programs\\${p}\\${k}_${p.split('-')[0]}-${between(100, 999)}.${x}`; };

    const file = (sec, u, process, action, path, bytes) => add(sec, 'file', { host: WS[u] ? WS[u].host : 'FS01', user: u, process, action, path, bytes, prev_path: '-' });
    const usb = (sec, u, action, device, serial, path, bytes) => add(sec, 'usb', { host: WS[u].host, user: u, action, device, serial, path: path || '-', bytes: bytes || 0 });
    const proxy = (sec, u, method, domain, url, category, bytes_out, bytes_in) => add(sec, 'proxy', { host: WS[u].host, user: u, method, domain, url, category, bytes_out, bytes_in });
    const mail = (sec, direction, sender, recipient, subject, attachment, bytes) => add(sec, 'email', { direction, sender, recipient, subject, attachment, bytes: bytes || between(4000, 60000), verdict: 'delivered' });
    const addr = (u) => `${u}@${DOM}`;

    const SITES = [
      ['outlook.office.com', 'Business/Email'], ['corvidaero.sharepoint.com', 'Business/Collaboration'], ['corvidaero-my.sharepoint.com', 'Cloud Storage (sanctioned)'],
      ['www.mcmaster.com', 'Business/Shopping'], ['www.engineeringtoolbox.com', 'Reference'], ['www.google.com', 'Search'], ['www.linkedin.com', 'Social Networking'],
      ['www.espn.com', 'Sports'], ['teams.microsoft.com', 'Business/Collaboration'], ['www.weather.gov', 'News'],
    ];

    // ================= background: a normal Friday =================
    USERS.forEach((u) => {
      const start = T(7, 30) + between(0, 50 * 60);
      const end = T(16, 30) + between(0, 50 * 60);
      for (let s = start; s < end; s += between(300, 1500)) {
        const r = rnd();
        if (r < 0.45) file(s, u, 'explorer.exe', 'read', fname(programOf(u)), between(40000, 9000000));
        else if (r < 0.55) file(s, u, 'SLDWORKS.exe', 'modify', fname(programOf(u)), between(200000, 30000000));
        else {
          const [d, c] = pick(SITES);
          proxy(s, u, d.includes('my.sharepoint') && rnd() < 0.5 ? 'PUT' : 'GET', d, `https://${d}/`, c, between(800, d.includes('sharepoint') ? 4000000 : 9000), between(4000, 900000));
        }
      }
    });

    // approved encrypted USB drives (IronKey) for test-lab data, and harmless USB devices
    usb(T(10, 12, 4), 'e.santos', 'connect', 'Kingston IronKey D300S 32GB', 'IK-0042117', '-');
    usb(T(10, 13, 30), 'e.santos', 'write', 'Kingston IronKey D300S 32GB', 'IK-0042117', 'F:\\TestLab\\K9_vibration_run14.xlsx', 2210441);
    usb(T(10, 20, 2), 'e.santos', 'disconnect', 'Kingston IronKey D300S 32GB', 'IK-0042117', '-');
    usb(T(8, 2, 10), 'h.osei', 'connect', 'Logitech USB Receiver', '-', '-');
    usb(T(13, 44, 0), 'n.patel', 'connect', 'Jabra Evolve2 65', '-', '-');

    // red herring: IT-approved archive migration by s.oyelaran (lots of reads, in hours)
    mail(T(8, 30, 2), 'internal', `it-ops@${DOM}`, addr('s.oyelaran'), 'Approved: CHG-2291 archive migration of closed programs today', '-');
    let m = T(13, 58);
    for (let k = 0; k < 540; k++) {
      file(m, 's.oyelaran', 'robocopy.exe', 'read', `\\\\FS01\\Engineering\\Archive\\Closed-${pick(['M1', 'M3', 'P5'])}\\${pick(['Rev', 'Drawing', 'Report'])}_${between(100, 999)}.${pick(['step', 'pdf', 'xlsx'])}`, between(30000, 4000000));
      m += between(4, 12);
    }

    // background email
    const EXT = ['quotes@titanalloys.com', 'qa@lakeshore-machining.com', 'rfq@boeing-supplierportal.com', 'buyer@arcwelding-supply.com', 'news@aerospace-weekly.com'];
    for (let i = 0; i < 120; i++) {
      const r = rnd();
      const t = between(T(7, 30), T(17, 10));
      if (r < 0.35) mail(t, 'inbound', pick(EXT), addr(pick(USERS)), pick(['RFQ 26-118', 'Re: CMM results', 'Weekly digest', 'Quote attached', 'Shipment ETA']), pick(['-', 'Quote_26118.pdf']));
      else if (r < 0.6) mail(t, 'outbound', addr(pick(USERS)), pick(EXT), pick(['Re: RFQ 26-118', 'PO 44821', 'Drawing question', 'Re: delivery']), pick(['-', '-', 'PO_44821.pdf']));
      else mail(t, 'internal', addr(pick(USERS)), addr(pick(USERS)), pick(['Design review moved to 2pm', 'Lunch?', 'Re: K9 torque spec', 'Friday cleanup', 'Re: FEA mesh']), '-');
    }

    // ================= the insider =================
    const RH = 'r.haskins';
    const PERSONAL = 'rhaskins.design@gmail.com';
    // the offer, then the resignation
    mail(T(7, 52, 10), 'inbound', 'talent@vantage-aerostructures.com', addr(RH), 'Offer letter - Senior Design Engineer', 'Offer_Haskins.pdf', 182211);
    mail(T(9, 2, 44), 'internal', addr(RH), addr('j.whitlock'), 'Resignation - last day June 26', '-');
    mail(T(9, 40, 12), 'internal', addr('j.whitlock'), `hr@${DOM}`, 'FW: Resignation - last day June 26', '-');

    // after hours: everyone else has gone home
    let s = T(18, 42, 5);
    const SRC = Object.keys(PROGRAMS);
    let copied = 0;
    for (let k = 0; k < 286; k++) {
      const p = k < 120 ? 'K9-Actuator' : pick(SRC);
      file(s, RH, 'explorer.exe', 'copy', fname(p), between(100000, 25000000));
      copied++;
      s += between(4, 12);
    }
    const ZIP = 'C:\\Users\\r.haskins\\Desktop\\portfolio_backup.zip';
    file(T(19, 41, 30), RH, '7zFM.exe', 'create', ZIP, 3221225472);
    // USB
    usb(T(19, 52, 2), RH, 'connect', 'SanDisk Extreme PRO 1TB', '4C530001250612', '-');
    usb(T(19, 53, 40), RH, 'write', 'SanDisk Extreme PRO 1TB', '4C530001250612', 'E:\\portfolio_backup.zip', 3221225472);
    usb(T(20, 4, 11), RH, 'disconnect', 'SanDisk Extreme PRO 1TB', '4C530001250612', '-');
    // personal cloud
    proxy(T(20, 6, 30), RH, 'GET', 'drive.google.com', 'https://drive.google.com/drive/my-drive', 'Cloud Storage (personal)', 3200, 412000);
    for (let k = 0; k < 9; k++) proxy(T(20, 7, 10) + k * 70, RH, 'PUT', 'drive.google.com', 'https://drive.google.com/upload/resumable', 'Cloud Storage (personal)', 357913941, 2200);
    // and a few key files by email, to himself
    mail(T(20, 22, 40), 'outbound', addr(RH), PERSONAL, 'notes', 'K9_test_summary.xlsx', 8400221);
    mail(T(20, 24, 2), 'outbound', addr(RH), PERSONAL, 'notes 2', 'K9_supplier_pricing.xlsx', 1104320);
    // cover tracks
    file(T(20, 31, 5), RH, 'explorer.exe', 'delete', ZIP, 0);
    proxy(T(20, 33, 0), RH, 'GET', 'www.google.com', 'https://www.google.com/search?q=how+to+clear+usb+history+windows', 'Search', 1200, 88000);

    return log.finish();
  }

  HUNT.registerCase({
    id: 'CAC-2026-0612',
    slug: 'two-weeks-notice',
    title: 'Two Weeks\' Notice',
    org: ORG,
    DATE,
    difficulty: 'Beginner',
    est: '30–45 min',
    tagline: 'An engineer resigned on Friday morning. On Monday, a rival bid with suspiciously familiar numbers. Did the designs walk out the door?',
    learn: [
      'Investigate an insider, not an outside hacker',
      'Spot activity outside a user\'s normal hours and projects',
      'Tell approved bulk work from data theft',
      'Trace USB, personal cloud and email exfiltration',
      'Build a timeline HR and legal can use',
    ],
    sources: ['email', 'file', 'usb', 'proxy'],
    briefing:
      'Monday, June 15. Legal wants a quiet review: a design engineer resigned on Friday to join a competitor, and the competitor just bid on a contract with numbers that look a lot like ours. ' +
      'You have Friday\'s email, file server, USB and web proxy logs. Find out what, if anything, left the company, and how.',
    placeholder: 'source=email subject="*resign*"   |   press / to focus',
    examples: [
      ['source=file | stats count by user, action | sort -count', 'Who touched the most files, and how?'],
      ['source=file time>=18:00 | stats count by user', 'Who was working after hours?'],
      ['source=usb | table time user action device', 'Every USB device plugged in today.'],
      ['source=proxy | stats sum(bytes_out) by user, category | sort -sum(bytes_out)', 'Who sent the most data out to the web, and to what kind of site?'],
    ],
    fields: {
      email: 'direction (inbound · outbound · internal), sender, recipient, subject, attachment, bytes, verdict',
      file: 'host, user, process, action (read · modify · copy · create · delete), path, bytes',
      usb: 'host, user, action (connect · write · disconnect), device, serial, path, bytes',
      proxy: 'host, user, method, domain, url, category, bytes_out, bytes_in',
    },
    build,
    QUESTIONS: [
      {
        id: 'q1', title: 'Who left', norm: 'user', hash: '01b8737e',
        prompt: 'Which employee resigned on Friday? (username)',
        hint: 'source=email subject="*resign*"',
        mitre: 'Insider risk: departing employee',
        explain: 'Resignation day to last day is the highest-risk window for data theft by employees. Many companies watch departing staff more closely during notice periods.',
      },
      {
        id: 'q2', title: 'Where to', norm: 'domain', hash: '86935c3d',
        prompt: 'Which company\'s domain sent him an offer letter?',
        hint: 'Look at all of his email that day: source=email recipient="r.haskins*" OR source=email sender="r.haskins*"',
        mitre: 'Context: motive',
        explain: 'The offer arrived the same morning he resigned. A move to a direct competitor raises the stakes for any data he takes.',
      },
      {
        id: 'q3', title: 'After hours', norm: 'time', hash: '48c49bf0',
        prompt: 'That evening he came back to the file server. At what time did the after-hours copying start? (HH:MM)',
        hint: 'source=file user=r.haskins time>=17:30 | head 1 . Compare to when everyone else stopped working.',
        mitre: 'T1039 · Data from Network Shared Drive',
        explain: 'Everyone else was gone by about 5:20 PM. His daytime activity looked normal; the evening session did not.',
      },
      {
        id: 'q4', title: 'How much', norm: 'num', hash: '958105ce',
        prompt: 'How many files did he copy from the file server that evening?',
        hint: 'source=file user=r.haskins action=copy | stats count',
        mitre: 'T1039 · Data from Network Shared Drive',
        explain: 'He copied from every program, not only K9-Actuator, which he worked on. Access to projects you don\'t work on is a strong insider signal, and a good argument for limiting share permissions to project teams.',
      },
      {
        id: 'q5', title: 'Packed up', norm: 'file', hash: 'fdd3cfed',
        prompt: 'He compressed everything into one archive. What was it called?',
        hint: 'source=file user=r.haskins action=create',
        mitre: 'T1560.001 · Archive Collected Data: Archive via Utility',
        explain: 'A 3 GB archive with an innocent name, made with 7-Zip on his desktop, then deleted later that evening to cover his tracks.',
      },
      {
        id: 'q6', title: 'Out the door', norm: 'word', hash: '8b5f6e2b',
        prompt: 'He copied the archive to a personal USB drive. What brand was it?',
        hint: 'source=usb user=r.haskins . Approved company drives are encrypted IronKeys.',
        mitre: 'T1052.001 · Exfiltration over USB',
        explain: 'Company policy only allows encrypted IronKey drives, like the one e.santos used for test-lab data that morning. A personal 1 TB drive is a policy violation on its own.',
      },
      {
        id: 'q7', title: 'Belt and braces', norm: 'domain', hash: '1f49517b',
        prompt: 'He also uploaded about 3 GB to a personal cloud storage site. Which domain?',
        hint: 'source=proxy user=r.haskins | stats sum(bytes_out) by domain, category | sort -sum(bytes_out)',
        mitre: 'T1567.002 · Exfiltration to Cloud Storage',
        explain: 'Company files belong in the sanctioned OneDrive (corvidaero-my.sharepoint.com). Uploads to personal storage from a work laptop after resigning are hard to explain innocently.',
      },
      {
        id: 'q8', title: 'Just in case', norm: 'email', hash: '1a014bd8',
        prompt: 'Finally, he emailed a couple of key spreadsheets out. To what address?',
        hint: 'source=email sender="r.haskins*" direction=outbound',
        mitre: 'T1048.003 · Exfiltration Over Unencrypted Non-C2 Protocol (email)',
        explain: 'Test results and supplier pricing, sent to a personal Gmail. That pricing is likely what showed up in the competitor\'s bid.',
      },
    ],
    DETECTIONS: [
      {
        id: 'd1', title: 'Bulk copy from the file server',
        prompt: 'Write a rule that flags one user copying a large number of files, without flagging the approved migration that only reads.',
        hint: 'Filter on the action, count per user, and keep the big ones: | stats count by user | search count>=...',
        truth: (e) => e.source === 'file' && e.action === 'copy',
        iocs: ['r.haskins', 'eng-10', 'k9-actuator'],
        example: 'source=file action=copy | stats count by user | search count>=100',
        explain: 'Data-loss tools flag volume per user against that user\'s own baseline. Adding "outside working hours" or "resigned recently" (from HR data) makes it much sharper.',
      },
      {
        id: 'd2', title: 'Unapproved USB storage',
        prompt: 'Write a rule that catches files written to any USB drive that isn\'t a company IronKey.',
        hint: 'Writes only, then exclude the approved device type with != and a wildcard.',
        truth: (e) => e.source === 'usb' && e.action === 'write' && !/IronKey/i.test(e.device),
        iocs: ['sandisk', 'r.haskins', '4c530001250612', 'eng-10'],
        example: 'source=usb action=write device!="*IronKey*"',
        explain: 'An allow-list (approved devices) beats a block-list (bad brands). Many companies go further and block unapproved USB storage entirely.',
      },
      {
        id: 'd3', title: 'Big upload to personal cloud',
        prompt: 'Write a rule that flags a user uploading a large amount of data to personal (not company) cloud storage.',
        hint: 'Filter on the proxy category, add up bytes_out per user, and set a threshold: | stats sum(bytes_out) by user | search sum(bytes_out)>=500000000',
        truth: (e) => e.source === 'proxy' && e.category === 'Cloud Storage (personal)',
        iocs: ['drive.google.com', 'r.haskins'],
        example: 'source=proxy category="Cloud Storage (personal)" | stats sum(bytes_out) by user | search sum(bytes_out)>=500000000',
        explain: 'Matching on the category instead of one domain also catches Dropbox, MEGA, Box and the rest, which a domain list would miss.',
      },
    ],
    REPORT_FACTS: [
      { label: 'Names the employee', any: ['r.haskins', 'haskins'] },
      { label: 'Gives the motive or destination', any: ['vantage', 'competitor', 'resign'] },
      { label: 'Covers the USB copy', any: ['usb', 'sandisk'] },
      { label: 'Covers the personal cloud upload', any: ['google drive', 'drive.google', 'personal cloud'] },
      { label: 'Covers the personal email', any: ['gmail', 'personal email', 'emailed'] },
    ],
    CHAIN: [
      ['07:52', 'Offer letter arrives from vantage-aerostructures.com', 'q2'],
      ['09:02', 'r.haskins resigns, last day June 26', 'q1'],
      ['18:42', 'After hours: 286 design files copied from every program', 'q4'],
      ['19:41', 'Everything zipped into portfolio_backup.zip (3 GB)', 'q5'],
      ['19:53', 'Archive written to a personal SanDisk USB drive', 'q6'],
      ['20:07', 'About 3 GB uploaded to personal Google Drive', 'q7'],
      ['20:22', 'Test summary and supplier pricing emailed to a personal Gmail', 'q8'],
      ['20:31', 'Archive deleted; searches how to clear USB history', null, 'T1070.004 · Indicator Removal: File Deletion'],
    ],
    response: [
      'Bring in HR and legal before taking any action. Insider cases depend on proper handling and preserved evidence.',
      'Disable r.haskins\'s access now rather than on his last day, and collect his laptop for forensic imaging.',
      'Preserve these logs and the Google Drive/Gmail evidence; legal can pursue the return of the data.',
      'Restrict share permissions to project teams, block unapproved USB storage and personal cloud uploads.',
      'Add a departing-employee watchlist so HR resignations trigger closer monitoring automatically.',
    ],
  });
})(typeof window !== 'undefined' ? window : globalThis);
