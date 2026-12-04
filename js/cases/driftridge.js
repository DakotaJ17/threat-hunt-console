/*
 * Case: Push Fatigue — Driftwood Ridge Title & Escrow
 * Cloud identity attack, no malware: password spray → MFA fatigue →
 * hidden inbox rules → business email compromise (wire fraud).
 *
 * Sources: signin (Entra ID sign-in log), audit (M365 unified audit log), email
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;
  const { rng, T, eventLog } = HUNT.util;

  const DATE = '2026-10-07';
  const ORG = 'Driftwood Ridge Title & Escrow';

  function build() {
    const { rnd, pick, between } = rng(91027);
    const DOM = 'driftridgetitle.com';
    const log = eventLog();
    const add = log.add;

    // ---------- people & places ----------
    const OFFICE = { ip: '203.0.113.10', location: 'Boise, ID, US', isp: 'Treasure Valley Fiber' };
    const HOMES = [
      { ip: '192.0.2.31', location: 'Meridian, ID, US', isp: 'Comcast Cable' },
      { ip: '192.0.2.47', location: 'Nampa, ID, US', isp: 'CenturyLink' },
      { ip: '192.0.2.58', location: 'Eagle, ID, US', isp: 'Comcast Cable' },
    ];
    const MOBILE = { ip: '192.0.2.214', location: 'Boise, ID, US', isp: 'T-Mobile USA' };
    const BEACH = { ip: '192.0.2.150', location: 'Destin, FL, US', isp: 'Spectrum' };
    const SPRAY = { ip: '198.51.100.23', location: 'Amsterdam, NL', isp: 'Quarkhost B.V. (hosting)' };
    const ATK = { ip: '198.51.100.88', location: 'Ashburn, VA, US', isp: 'Vultrix Cloud (hosting)' };

    const USERS = [
      'a.coleman', 'b.davenport', 'c.ferrell', 'd.gentry', 'e.harlan', 'f.irby', 'g.jarrell', 'h.kimbro',
      'j.lusk', 'k.maddox', 'l.pruitt', 'm.neeley', 'n.overton', 'p.stamper', 'r.sowell', 's.tidwell', 't.whitson',
    ];
    const REMOTE = { 'd.gentry': HOMES[0], 'k.maddox': HOMES[1], 's.tidwell': HOMES[2] };

    const UA = {
      chrome: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0 Safari/537.36',
      outlook: 'Microsoft Office/16.0 (Windows NT 10.0; Microsoft Outlook 16.0)',
      teams: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Teams/24295',
      ios: 'Outlook-iOS/2.0',
      atk: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/129.0 Safari/537.36',
    };
    const CODES = {
      0: '-',
      50126: 'Invalid username or password',
      50074: 'Strong authentication is required',
      500121: 'Authentication failed during strong authentication request',
      50034: 'User account does not exist in the directory',
    };

    const signin = (sec, user, app, where, client, ua, code, mfa) =>
      add(sec, 'signin', {
        user, app, src_ip: where.ip, location: where.location, isp: where.isp, client,
        user_agent: ua, result: code === 0 ? 'success' : 'failure', error_code: code, mfa, detail: CODES[code],
      });
    const audit = (sec, user, operation, workload, object, detail, src_ip) =>
      add(sec, 'audit', { user, operation, workload, object, detail: detail || '-', src_ip });
    const mail = (sec, direction, sender, recipient, subject, attachment, src_ip, verdict) =>
      add(sec, 'email', { direction, sender, recipient, subject, attachment, src_ip, verdict: verdict || 'delivered' });
    const addr = (u) => u + '@' + DOM;

    // ---------- benign background ----------
    const APPS = [
      ['Office 365 Exchange Online', 'Mobile Apps and Desktop clients', UA.outlook],
      ['Office 365 Exchange Online', 'Mobile Apps and Desktop clients', UA.outlook],
      ['Microsoft Teams', 'Mobile Apps and Desktop clients', UA.teams],
      ['SharePoint Online', 'Browser', UA.chrome],
      ['OfficeHome', 'Browser', UA.chrome],
    ];
    const DOCS = [
      'Closing Disclosure - 118 Larkspur Ct.pdf', 'Title Commitment - 4410 Ridgecrest Dr.pdf', 'Settlement Statement - 902 Canyon Rd.pdf',
      'Payoff Letter - Summit Valley.pdf', 'October Closing Schedule.xlsx', 'Escrow Reconciliation Sept.xlsx', 'Survey - Lot 14 Sagebrush.pdf',
      'Deed - 77 Juniper Way.docx', 'Owner Affidavit Template.docx', 'Recording Fees 2026.xlsx',
    ];
    const SITES = ['Closings', 'Title', 'Accounting', 'Shared'];
    const homeOf = (u) => REMOTE[u] || OFFICE;

    USERS.forEach((u) => {
      const where = u === 'b.davenport' ? BEACH : homeOf(u);
      const start = T(7, 30) + between(0, 75 * 60);

      // e.harlan can never remember his new password (red herring)
      if (u === 'e.harlan') {
        for (let i = 0; i < 5; i++) signin(start - 260 + i * 41, u, 'OfficeHome', where, 'Browser', UA.chrome, 50126, 'none');
      }
      // first sign-in of the day needs MFA
      signin(start, u, 'OfficeHome', where, 'Browser', UA.chrome, 0, 'push approved');
      if (u === 'b.davenport') {
        // on vacation in Florida: only checks mail on her phone, twice
        signin(T(9, 40) + between(0, 600), u, 'Office 365 Exchange Online', BEACH, 'Mobile Apps and Desktop clients', UA.ios, 0, 'previously satisfied');
        signin(T(15, 10) + between(0, 600), u, 'Office 365 Exchange Online', BEACH, 'Mobile Apps and Desktop clients', UA.ios, 0, 'previously satisfied');
        return;
      }
      const end = T(16, 40) + between(0, 50 * 60);
      for (let c = start + between(60, 400); c < end; c += between(500, 2200)) {
        const [app, client, ua] = pick(APPS);
        signin(c, u, app, where, client, ua, 0, 'previously satisfied');
      }
      // evening phone check for some
      if (rnd() < 0.5) signin(T(18, 30) + between(0, 7200), u, 'Office 365 Exchange Online', MOBILE, 'Mobile Apps and Desktop clients', UA.ios, 0, 'previously satisfied');

      // SharePoint + mailbox activity
      for (let c = start + between(300, 1200); c < end; c += between(300, 1500)) {
        const r = rnd();
        if (r < 0.45) audit(c, u, 'FileAccessed', 'SharePoint', `/sites/${pick(SITES)}/Shared Documents/${pick(DOCS)}`, '-', where.ip);
        else if (r < 0.65) audit(c, u, 'FileModified', 'SharePoint', `/sites/${pick(SITES)}/Shared Documents/${pick(DOCS)}`, '-', where.ip);
        else if (r < 0.75) audit(c, u, 'FileDownloaded', 'SharePoint', `/sites/${pick(SITES)}/Shared Documents/${pick(DOCS)}`, '-', where.ip);
        else if (r < 0.9) audit(c, u, 'MailItemsAccessed', 'Exchange', 'Inbox', 'ClientInfo=Outlook; ItemCount=' + between(1, 12), where.ip);
        else audit(c, u, 'Send', 'Exchange', 'Sent Items', '-', where.ip);
      }
    });

    // ---------- email background ----------
    const EXT = [
      'closings@summitvalleybank.com', 'loanops@heritagecu.org', 'm.ramsey@peakrealtygroup.com', 'tara@sawtoothrealty.com',
      'j.boyd@county-recorder-office.com', 'noreply@docusign.net', 'payoffs@pinnaclemortgage.com', 'surveys@highdesertsurvey.com',
      'brad.c@crestlinerealty.com', 'escrow@westlandtitle.com',
    ];
    const SUBJ = [
      'Re: Closing Disclosure - 118 Larkspur Ct', 'Payoff request - 4410 Ridgecrest Dr', 'Recording confirmation', 'Re: Title commitment questions',
      'Survey attached - Lot 14', 'Closing scheduled 10/10 2:00 PM', 'Re: HOA estoppel letter', 'Lender instructions',
      'Re: Seller ID verification', 'Final walkthrough', 'Updated CD - please review', 'Re: Earnest money receipt', 'Commission disbursement',
    ];
    const ATT = ['CD_118LarkspurCt.pdf', 'PayoffStmt_4410.pdf', 'Survey_Lot14.pdf', 'LenderInstructions.pdf', 'Estoppel.pdf', '-', '-', '-'];
    for (let i = 0; i < 260; i++) {
      const r = rnd();
      const t = between(T(7, 10), T(17, 30));
      if (r < 0.4) {
        mail(t, 'inbound', pick(EXT), addr(pick(USERS)), pick(SUBJ), pick(ATT), '203.0.113.' + between(60, 99));
      } else if (r < 0.75) {
        const u = pick(USERS.filter((x) => x !== 'b.davenport'));
        mail(t, 'outbound', addr(u), pick(EXT), pick(SUBJ), pick(ATT), homeOf(u).ip);
      } else {
        const u = pick(USERS);
        mail(t, 'internal', addr(u), addr(pick(USERS)), pick(['Lunch order', 'Re: file 26-0412', 'Copier is jammed again', 'Who has the Sagebrush file?', 'PTO next Friday', 'Re: closing room schedule']), '-', homeOf(u).ip);
      }
    }
    const PHISH = [
      ['docs@docusign-closings.co', 'DocuSign: Closing package ready to sign'],
      ['it-support@driftridgetitle-help.com', 'Password expires today - keep current password'],
      ['voicemail@m365-voicecenter.net', 'New voicemail from (208) 555-0142'],
    ];
    PHISH.forEach(([s, subj]) => mail(between(T(7, 0), T(16, 0)), 'inbound', s, addr(pick(USERS)), subj, pick(['-', 'Message.htm']), '203.0.113.' + between(150, 200), 'quarantined'));

    // ---------- red herrings ----------
    audit(T(9, 40, 22), 'c.ferrell', 'New-InboxRule', 'Exchange', 'c.ferrell',
      'Name="Newsletters" From="news@realtors-weekly-digest.org" MoveToFolder="Newsletters"', OFFICE.ip);
    audit(T(10, 12, 9), 'p.stamper', 'User registered security info', 'AzureActiveDirectory', 'Microsoft Authenticator',
      'Device="iPhone 14" (new hire onboarding)', OFFICE.ip);

    // ---------- the attack ----------
    const V = 'l.pruitt';
    const BUYER = 'k.ostrander@gemvalleymail.com';
    const DROP = 'lpruitt.closings@fastinbox-mail.net';
    const PROP = '2207 Sagebrush Ln';

    // 1) password spray: two passes, one password each, every account
    const targets = USERS.concat(['admin', 'scanner', 'info', 'closings', 'j.thompson']);
    const order = targets.slice();
    for (let i = order.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [order[i], order[j]] = [order[j], order[i]]; }
    let t = T(2, 14, 3);
    order.forEach((u) => {
      const code = !USERS.includes(u) ? 50034 : u === V ? 50074 : 50126;
      signin(t, u, 'Office 365 Exchange Online', SPRAY, 'Other clients', 'BAV2ROPC', code, code === 50074 ? 'required' : 'none');
      t += between(18, 34);
    });
    t = T(2, 31, 40);
    order.filter((u) => USERS.includes(u) && u !== V).forEach((u) => {
      signin(t, u, 'Office 365 Exchange Online', SPRAY, 'Other clients', 'BAV2ROPC', 50126, 'none');
      t += between(18, 34);
    });

    // 2) MFA fatigue: 14 pushes denied or ignored, then she taps Approve
    t = T(7, 41, 5);
    for (let i = 0; i < 14; i++) {
      signin(t, V, 'OfficeHome', ATK, 'Browser', UA.atk, 500121, i % 3 === 1 ? 'push timed out' : 'push denied');
      t += between(55, 85);
    }
    signin(T(7, 58, 41), V, 'OfficeHome', ATK, 'Browser', UA.atk, 0, 'push approved');

    // her own normal day starts at the office
    const vStart = T(8, 24, 12);
    signin(vStart, V, 'OfficeHome', OFFICE, 'Browser', UA.chrome, 0, 'push approved');
    for (let c = vStart + 200; c < T(17, 5); c += between(900, 3000)) {
      const [app, client, ua] = pick(APPS);
      signin(c, V, app, OFFICE, client, ua, 0, 'previously satisfied');
    }
    for (let c = vStart + 500; c < T(17, 0); c += between(700, 2200)) {
      audit(c, V, rnd() < 0.5 ? 'FileAccessed' : 'MailItemsAccessed', rnd() < 0.5 ? 'SharePoint' : 'Exchange',
        rnd() < 0.5 ? `/sites/Closings/Shared Documents/${pick(DOCS)}` : 'Inbox', '-', OFFICE.ip);
    }

    // 3) attacker in the mailbox (session token reused all day)
    for (let c = T(7, 59, 30); c < T(15, 30); c += between(1500, 3300)) {
      signin(c, V, pick(['Office 365 Exchange Online', 'Office 365 Exchange Online', 'SharePoint Online']), ATK, 'Browser', UA.atk, 0, 'previously satisfied');
    }
    audit(T(8, 3, 12), V, 'New-InboxRule', 'Exchange', V,
      'Name="." SubjectOrBodyContainsWords="wire,payoff,escrow,closing,funds" MoveToFolder="RSS Feeds" MarkAsRead=True StopProcessingRules=False', ATK.ip);
    audit(T(8, 4, 40), V, 'New-InboxRule', 'Exchange', V,
      `Name=".." SubjectOrBodyContainsWords="wire,payoff,escrow,closing,funds" ForwardTo="${DROP}"`, ATK.ip);
    [['wire instructions', T(8, 7, 2)], ['closing 10/9', T(8, 8, 30)], ['payoff', T(8, 10, 11)], [PROP, T(8, 12, 48)]].forEach(([q, s]) =>
      audit(s, V, 'SearchQueryInitiatedExchange', 'Exchange', 'Mailbox search', `Query="${q}"`, ATK.ip));
    for (let i = 0; i < 6; i++) audit(T(8, 13, 20) + i * between(20, 50), V, 'MailItemsAccessed', 'Exchange', 'Inbox', 'ClientInfo=OWA; ItemCount=' + between(3, 30), ATK.ip);
    audit(T(8, 19, 3), V, 'FileDownloaded', 'SharePoint', '/sites/Closings/Shared Documents/October Closing Schedule.xlsx', '-', ATK.ip);

    // 4) persistence: their own authenticator
    audit(T(8, 31, 15), V, 'User registered security info', 'AzureActiveDirectory', 'Microsoft Authenticator', 'Device="Pixel 8 Pro"', ATK.ip);

    // 5) the real wiring instructions go out, and the buyer replies
    mail(T(9, 15, 30), 'outbound', addr(V), BUYER, `Wiring Instructions - ${PROP} - Closing 10/9`, 'DRTE_Wiring_Instructions.pdf', OFFICE.ip);
    mail(T(9, 15, 31), 'outbound', addr(V), DROP, `FW: Wiring Instructions - ${PROP} - Closing 10/9`, 'DRTE_Wiring_Instructions.pdf', '-');
    mail(T(11, 2, 7), 'inbound', BUYER, addr(V), `Re: Wiring Instructions - ${PROP} - Closing 10/9`, '-', '203.0.113.88');
    mail(T(11, 2, 8), 'outbound', addr(V), DROP, `FW: Re: Wiring Instructions - ${PROP} - Closing 10/9`, '-', '-');
    mail(T(12, 26, 40), 'inbound', 'payoffs@pinnaclemortgage.com', addr(V), `Payoff request - ${PROP}`, 'PayoffStmt_2207.pdf', '203.0.113.71');
    mail(T(12, 26, 41), 'outbound', addr(V), DROP, `FW: Payoff request - ${PROP}`, 'PayoffStmt_2207.pdf', '-');
    mail(T(15, 48, 2), 'inbound', 'closings@summitvalleybank.com', addr(V), 'Escrow funds received - file 26-0398', '-', '203.0.113.64');
    mail(T(15, 48, 3), 'outbound', addr(V), DROP, 'FW: Escrow funds received - file 26-0398', '-', '-');

    // 6) the fraud, then cleanup
    mail(T(14, 2, 18), 'outbound', addr(V), BUYER, `UPDATED Wiring Instructions - ${PROP} (please use these)`, 'DRTE_Wiring_Instructions_REVISED.pdf', ATK.ip);
    audit(T(14, 2, 19), V, 'Send', 'Exchange', 'Sent Items', `Subject="UPDATED Wiring Instructions - ${PROP} (please use these)"`, ATK.ip);
    audit(T(14, 3, 2), V, 'MoveToDeletedItems', 'Exchange', 'Sent Items', `Subject="UPDATED Wiring Instructions - ${PROP} (please use these)"`, ATK.ip);
    audit(T(14, 3, 40), V, 'SoftDelete', 'Exchange', 'Deleted Items', `Subject="UPDATED Wiring Instructions - ${PROP} (please use these)"`, ATK.ip);
    mail(T(14, 37, 51), 'inbound', BUYER, addr(V), `Re: UPDATED Wiring Instructions - ${PROP} (please use these)`, '-', '203.0.113.88');
    mail(T(14, 37, 52), 'outbound', addr(V), DROP, `FW: Re: UPDATED Wiring Instructions - ${PROP} (please use these)`, '-', '-');

    return log.finish();
  }

  HUNT.registerCase({
    id: 'DRT-2026-1009',
    slug: 'push-fatigue',
    title: 'Push Fatigue',
    org: ORG,
    DATE,
    difficulty: 'Beginner',
    est: '30–45 min',
    tagline: 'No malware, just a stolen login. A buyer\'s closing funds went to the wrong bank account. Work out how.',
    learn: [
      'Read cloud (Entra ID) sign-in logs',
      'Tell a password spray from a brute force',
      'Spot MFA fatigue (push bombing)',
      'Find malicious inbox rules',
      'Trace business email compromise (BEC)',
      'Catch attacker persistence in identity',
    ],
    sources: ['signin', 'audit', 'email'],
    briefing:
      'Thursday, Oct 9, 10:40 AM. The bank just called: a buyer\'s closing funds ($386,000) were wired yesterday to an account that isn\'t ours. ' +
      'The buyer says one of our staff emailed him "updated wiring instructions." Nobody here remembers sending them. ' +
      'You have Tuesday\'s Microsoft 365 sign-in, audit and email logs. Find out how the attacker got in and what they did.',
    placeholder: 'source=signin result=failure | stats count by src_ip   |   press / to focus',
    examples: [
      ['source=signin result=failure | stats count dc(user) by src_ip', 'Many users from one IP = password spray. Many tries at one user = brute force.'],
      ['source=signin | stats count by location, isp', 'Where do sign-ins come from? Hosting providers deserve a closer look.'],
      ['source=signin | stats count by error_code, detail', 'What do the sign-in error codes mean?'],
      ['source=audit | stats count by operation', 'Which mailbox and directory actions happened that day?'],
      ['source=email direction=outbound | top recipient', 'Who was the company emailing outside the org?'],
    ],
    fields: {
      signin: 'user, app, src_ip, location, isp, client, user_agent, result, error_code (0 ok · 50126 wrong password · 50074 MFA required · 500121 MFA failed · 50034 no such user), mfa, detail',
      audit: 'user, operation, workload (Exchange · SharePoint · AzureActiveDirectory), object, detail, src_ip',
      email: 'direction (inbound · outbound · internal), sender, recipient, subject, attachment, src_ip, verdict',
    },
    build,
    QUESTIONS: [
      {
        id: 'q1', title: 'Password spray', norm: 'ip', hash: '6974e529',
        prompt: 'Someone tried one password against nearly every account overnight. What IP address did it come from?',
        hint: 'source=signin result=failure | stats count dc(user) by src_ip . A spray touches many different users a few times each.',
        mitre: 'T1110.003 · Brute Force: Password Spraying',
        explain: 'One IP at a hosting provider in the Netherlands tried every account (and a few that don\'t exist) twice, about 25 seconds apart, using legacy authentication (BAV2ROPC). e.harlan\'s five failures were just him mistyping a new password at the office.',
      },
      {
        id: 'q2', title: 'Cracked account', norm: 'user', hash: '2053041a',
        prompt: 'The spray guessed one user\'s password correctly. Which user? (username)',
        hint: 'Filter to the spray IP and group by error code: | stats count by error_code, user . 50126 means wrong password. One user got a different code.',
        mitre: 'T1078.004 · Valid Accounts: Cloud Accounts',
        explain: 'Error 50074 ("strong authentication is required") only appears after the password is accepted. MFA stopped the login, but the attacker now knew the password was right.',
      },
      {
        id: 'q3', title: 'Push bombing', norm: 'num', hash: '160874b8',
        prompt: 'That morning the user was flooded with MFA prompts. How many did she deny or ignore before approving one?',
        hint: 'source=signin user=<that user> error_code=500121 | stats count by src_ip',
        mitre: 'T1621 · Multi-Factor Authentication Request Generation',
        explain: 'Repeated push prompts wear people down until they tap Approve to make them stop. Number matching, and limits on how many prompts can be sent in a row, defeat this.',
      },
      {
        id: 'q4', title: 'Foot in the door', norm: 'time', hash: '459eea22',
        prompt: 'At what time did she approve the attacker\'s sign-in? (HH:MM)',
        hint: 'Same user and IP as the failed MFA prompts. Look for the first result=success.',
        mitre: 'T1078.004 · Valid Accounts: Cloud Accounts',
        explain: 'She approved from home at 7:58 AM, before she got to the office. Her own sign-in came from the office IP about 25 minutes later. Same account, two places at once.',
      },
      {
        id: 'q5', title: 'Hiding the evidence', norm: 'text', hash: 'd14f6ffc',
        prompt: 'Minutes later the attacker created an inbox rule to hide replies. Which folder did it move messages into?',
        hint: 'source=audit operation=New-InboxRule . Compare the rules created that day. One of them is a normal newsletter rule.',
        mitre: 'T1564.008 · Hide Artifacts: Email Hiding Rules',
        explain: 'The rule was named "." and matched words like wire, payoff and escrow. It marked those messages as read and moved them to RSS Feeds, a folder nobody opens, so she never saw the buyer\'s replies.',
      },
      {
        id: 'q6', title: 'Copies to the attacker', norm: 'email', hash: 'd74f124d',
        prompt: 'A second rule sent copies of the same messages outside the company. To what address?',
        hint: 'Read the detail field of the other New-InboxRule, or look for outbound mail with no src_ip.',
        mitre: 'T1114.003 · Email Collection: Email Forwarding Rule',
        explain: 'Every wire, payoff and closing email was forwarded to a lookalike address. That told the attacker exactly when the buyer was about to send money.',
      },
      {
        id: 'q7', title: 'The fraud', norm: 'user', hash: 'f9a56d8a',
        prompt: 'Who received the fraudulent "updated" wiring instructions? (email address)',
        hint: 'source=email src_ip=<attacker IP>. The attacker sent mail from the same IP they signed in from.',
        mitre: 'T1656 · Impersonation (business email compromise)',
        explain: 'The real instructions went out at 9:15 from the office. At 2:02 PM the attacker replied in the same thread from her mailbox with "revised" instructions, then deleted the sent copy (MoveToDeletedItems, then SoftDelete).',
      },
      {
        id: 'q8', title: 'Staying in', norm: 'text', hash: '70713041',
        prompt: 'The attacker set up their own MFA method so they could come back even after a password reset. What device did they register?',
        hint: 'source=audit operation="User registered security info". The new hire registering her phone is expected. Which registration came from the attacker\'s IP?',
        mitre: 'T1098.005 · Account Manipulation: Device Registration',
        explain: 'Resetting the password alone would not have locked them out. The rogue authenticator, both inbox rules and the active sessions all have to be removed.',
      },
    ],
    DETECTIONS: [
      {
        id: 'd1', title: 'Password spray alert',
        prompt: 'Write a rule that flags a password spray: one source failing against many different accounts.',
        hint: 'Count distinct users per source IP among failed sign-ins, then keep the sources above a threshold: ... | stats dc(user) by src_ip | search dc(user)>=10',
        truth: (e) => e.source === 'signin' && e.src_ip === '198.51.100.23',
        iocs: ['198.51.100.23', 'quarkhost', 'amsterdam'],
        example: 'source=signin result=failure | stats dc(user) by src_ip | search dc(user)>=10',
        explain: 'This catches any spray from any IP. Blocking one IP only stops one attacker until they rent another server.',
      },
      {
        id: 'd2', title: 'MFA fatigue alert',
        prompt: 'Write a rule that fires when one user gets a burst of failed or denied MFA prompts.',
        hint: 'Error 500121 means the MFA step failed. Count them per user and alert above a threshold.',
        truth: (e) => e.source === 'signin' && e.error_code === 500121,
        iocs: ['198.51.100.88', 'l.pruitt', 'vultrix', 'ashburn'],
        example: 'source=signin error_code=500121 | stats count by user | search count>=5',
        explain: 'Five or more denied pushes for one person is rare in normal use. Pair this with number matching so a tired "Approve" can\'t finish the login.',
      },
      {
        id: 'd3', title: 'Suspicious inbox rule',
        prompt: 'Write a rule that catches inbox rules hiding mail in RSS Feeds or forwarding it outside, without flagging the normal newsletter rule.',
        hint: 'Filter New-InboxRule events on what the rule does (its detail). AND binds tighter than OR, so repeat the base terms on each side: A B OR A C',
        truth: (e) => e.source === 'audit' && e.operation === 'New-InboxRule' && e.user === 'l.pruitt',
        iocs: ['fastinbox', 'lpruitt.closings', '198.51.100.88', 'l.pruitt'],
        example: 'source=audit operation=New-InboxRule detail="*RSS Feeds*" OR source=audit operation=New-InboxRule detail="*ForwardTo*"',
        explain: 'Rules that move mail to RSS Feeds, Archive or Deleted Items, or forward externally, are classic BEC tradecraft. Most real users never create them.',
      },
    ],
    REPORT_FACTS: [
      { label: 'Names the compromised account', any: ['l.pruitt', 'pruitt'] },
      { label: 'Explains how the password was guessed', any: ['spray'] },
      { label: 'Explains how MFA was beaten', any: ['mfa fatigue', 'push bomb', 'push fatigue', 'mfa prompt', 'push prompt', 'approved'] },
      { label: 'Describes the hidden or forwarding inbox rules', any: ['inbox rule', 'rss feeds', 'forward'] },
      { label: 'Describes the wire fraud', any: ['wire', 'wiring'] },
      { label: 'Includes an attacker IP', any: ['198.51.100.23', '198.51.100.88'] },
    ],
    CHAIN: [
      ['02:14', 'Password spray from 198.51.100.23 (Quarkhost, NL) against every account; l.pruitt\'s password works', 'q1'],
      ['07:41', '14 MFA push prompts from 198.51.100.88 (Vultrix Cloud, Ashburn)', 'q3'],
      ['07:58', 'l.pruitt approves a prompt; attacker is in', 'q4'],
      ['08:03', 'Inbox rule "." hides wire/payoff/escrow mail in RSS Feeds', 'q5'],
      ['08:04', 'Inbox rule ".." forwards the same mail to lpruitt.closings@fastinbox-mail.net', 'q6'],
      ['08:07', 'Mailbox searched for wire instructions; closing schedule downloaded', null, 'T1114.002 · Remote Email Collection'],
      ['08:31', 'Rogue Microsoft Authenticator (Pixel 8 Pro) registered', 'q8'],
      ['14:02', 'Fake "UPDATED" wiring instructions sent to the buyer', 'q7'],
      ['14:03', 'Sent message deleted, then purged from Deleted Items', null, 'T1070.008 · Clear Mailbox Data'],
    ],
    response: [
      'Call the bank\'s fraud department immediately to request a wire recall. Speed matters; file a report at ic3.gov.',
      'Revoke all of l.pruitt\'s sessions, reset her password, and remove the Pixel 8 Pro authenticator and both inbox rules.',
      'Block 198.51.100.23 and 198.51.100.88; block legacy authentication (BAV2ROPC) with Conditional Access.',
      'Turn on MFA number matching and alert on new inbox rules that forward externally or target RSS Feeds.',
      'Tell clients that wiring instructions never change by email; confirm by phone using a known number.',
    ],
  });
})(typeof window !== 'undefined' ? window : globalThis);
