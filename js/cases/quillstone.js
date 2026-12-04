/*
 * Case: Key Leak — Quillstone Media
 * AWS: access key pushed to a public GitHub repo → attacker recon → backdoor
 * IAM user with admin → attempt to stop CloudTrail → S3 theft → crypto instances.
 *
 * Sources: cloudtrail, github (org audit log)
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;
  const { rng, T, eventLog } = HUNT.util;

  const DATE = '2026-07-22';
  const ORG = 'Quillstone Media';

  function build() {
    const { rnd, pick, between } = rng(72226);
    const log = eventLog();
    const add = log.add;

    const OFFICE = '203.0.113.30';
    const VPNS = { 'n.ferreira': '192.0.2.41', 'k.watanabe': '192.0.2.52', 'ops.lee': OFFICE, 'd.mensah': '192.0.2.67', 's.ivanova': OFFICE };
    const KEYS = { 'n.ferreira': 'AKIA4QSM7NF2Q8XK7Q2X', 'k.watanabe': 'AKIA4QSM3KW9LM1P0R5B', 'd.mensah': 'AKIA4QSM8DM4TT6V2C9N', 's.ivanova': 'AKIA4QSM1SI7HH3J8W4E', 'ops.lee': 'ASIA4QSMCONSOLE00LEE' };
    const ATK1 = '198.51.100.201';
    const ATK2 = '198.51.100.202';
    const BACKDOOR = 'aws-support-sync';
    const BKEY = 'AKIA4QSM9ZZ0SUPP0RT1';
    const UA = {
      cli: 'aws-cli/2.17.8 Python/3.11.8 Darwin/23.5.0',
      console: 'console.amazonaws.com',
      sdk: 'Boto3/1.34.90 Python/3.12.3 Linux/6.5.0',
      tf: 'APN/1.0 HashiCorp/1.0 Terraform/1.8.5',
      gha: 'aws-sdk-js/3.588.0 github-actions',
      atk: 'Boto3/1.34.11 Python/3.10.12 Linux/5.15.0-1052-kali',
    };

    const ct = (sec, user, event, service, src_ip, ua, region, resource, extra) =>
      add(sec, 'cloudtrail', Object.assign({ user, event, service, src_ip, user_agent: ua, region, resource: resource || '-', bucket: '-', access_key: KEYS[user] || '-', error: '-' }, extra || {}));
    const gh = (sec, actor, action, repo, detail, src_ip) => add(sec, 'github', { actor, action, repo, detail, src_ip });

    // ================= background =================
    const BUCKETS = ['qsm-media-assets', 'qsm-podcast-masters', 'qsm-web-static'];
    const READS = ['DescribeInstances', 'DescribeSecurityGroups', 'ListFunctions', 'GetMetricData', 'DescribeLogGroups', 'GetFunction', 'DescribeDBInstances'];
    const SVC = { DescribeInstances: 'ec2', DescribeSecurityGroups: 'ec2', ListFunctions: 'lambda', GetFunction: 'lambda', GetMetricData: 'monitoring', DescribeLogGroups: 'logs', DescribeDBInstances: 'rds' };
    Object.keys(VPNS).forEach((u) => {
      const ip = VPNS[u];
      const start = between(T(8, 30), T(9, 40));
      if (u === 'ops.lee' || u === 's.ivanova') ct(start, u, 'ConsoleLogin', 'signin', ip, UA.console, 'us-east-1', '-', { access_key: '-', detail: 'MFAUsed=Yes' });
      for (let s = start + 60; s < T(17, 30); s += between(240, 900)) {
        const r = rnd();
        const ua = u === 'ops.lee' || u === 's.ivanova' ? UA.console : rnd() < 0.7 ? UA.cli : UA.tf;
        const region = rnd() < 0.8 ? 'us-east-1' : 'us-west-2';
        if (r < 0.6) { const ev = pick(READS); ct(s, u, ev, SVC[ev], ip, ua, region); }
        else if (r < 0.85) { const b = pick(BUCKETS); ct(s, u, pick(['GetObject', 'PutObject', 'ListObjectsV2']), 's3', ip, ua, 'us-east-1', `${b}/${pick(['ep', 'clip', 'promo', 'thumb'])}-${between(100, 999)}.${pick(['mp3', 'mp4', 'png', 'json'])}`, { bucket: b }); }
        else ct(s, u, pick(['UpdateFunctionCode', 'PutMetricAlarm', 'CreateLogStream', 'AuthorizeSecurityGroupIngress']), pick(['lambda', 'monitoring', 'logs', 'ec2']), ip, ua, region);
      }
    });
    // CI: GitHub Actions assumes a deploy role and syncs the website + a nightly media batch
    for (let s = T(0, 5); s < T(23, 0); s += between(3000, 7000)) {
      ct(s, 'github-actions-deploy', 'AssumeRoleWithWebIdentity', 'sts', '192.0.2.10', UA.gha, 'us-east-1', 'role/github-actions-deploy', { access_key: 'ASIA4QSMGHA' + between(100000000, 999999999) });
      for (let k = 0; k < between(3, 8); k++) ct(s + 5 + k, 'github-actions-deploy', 'PutObject', 's3', '192.0.2.10', UA.gha, 'us-east-1', `qsm-web-static/assets/app.${between(1000, 9999)}.js`, { bucket: 'qsm-web-static', access_key: '-' });
    }
    let bs = T(2, 0, 10);
    for (let k = 0; k < 64; k++) { ct(bs, 'media-transcoder', 'GetObject', 's3', '10.40.3.17', UA.sdk, 'us-east-1', `qsm-podcast-masters/raw/ep-${600 + k}.wav`, { bucket: 'qsm-podcast-masters', access_key: '-' }); bs += between(4, 12); }

    // red herring: approved IAM change in the morning
    ct(T(10, 31, 4), 'ops.lee', 'CreateUser', 'iam', OFFICE, UA.console, 'us-east-1', 'user/svc-analytics', { access_key: '-' });
    ct(T(10, 31, 40), 'ops.lee', 'AttachUserPolicy', 'iam', OFFICE, UA.console, 'us-east-1', 'user/svc-analytics policy/ReadOnlyAccess', { access_key: '-' });

    // GitHub background
    const REPOS = ['quillstone/web', 'quillstone/infra', 'quillstone/podcast-uploader', 'quillstone/transcoder'];
    const DEVS = { 'nferreira-dev': '192.0.2.41', 'kwatanabe': '192.0.2.52', 'dmensah': '192.0.2.67' };
    Object.entries(DEVS).forEach(([a, ip]) => {
      for (let s = between(T(9, 0), T(10, 0)); s < T(17, 30); s += between(1500, 4200)) {
        const r = rnd();
        gh(s, a, r < 0.6 ? 'git.push' : r < 0.85 ? 'pull_request.create' : 'pull_request.merge', pick(REPOS), r < 0.6 ? `branch=${pick(['main', 'feature/rss', 'fix/upload-retry', 'chore/deps'])} files=${between(1, 6)}` : `#${between(100, 400)}`, ip);
      }
    });

    // ================= the leak and the attack =================
    const NF = 'n.ferreira';
    gh(T(14, 52, 18), 'nferreira-dev', 'repo.visibility_change', 'quillstone/podcast-uploader', 'private -> public ("sharing with the contractor")', VPNS[NF]);
    gh(T(15, 1, 40), 'nferreira-dev', 'git.push', 'quillstone/podcast-uploader', 'branch=main files=uploader.py,.env,README.md', VPNS[NF]);
    gh(T(15, 31, 2), 'github-secret-scanning', 'secret_scanning_alert.create', 'quillstone/podcast-uploader', 'Amazon AWS Access Key ID AKIA4QSM7NF2Q8XK7Q2X found in .env', '-');

    // attacker's key scanner finds it within minutes
    const A = (sec, event, service, region, resource, extra) => ct(sec, NF, event, service, ATK1, UA.atk, region, resource, extra);
    A(T(15, 5, 12), 'GetCallerIdentity', 'sts', 'us-east-1');
    A(T(15, 5, 40), 'ListBuckets', 's3', 'us-east-1');
    A(T(15, 6, 2), 'ListUsers', 'iam', 'us-east-1');
    A(T(15, 6, 20), 'ListAttachedUserPolicies', 'iam', 'us-east-1', 'user/n.ferreira');
    A(T(15, 6, 51), 'GetAccountAuthorizationDetails', 'iam', 'us-east-1');
    A(T(15, 7, 30), 'DescribeRegions', 'ec2', 'us-east-1');
    A(T(15, 7, 33), 'GetServiceQuota', 'servicequotas', 'ap-southeast-2', 'L-1216C47A');
    // backdoor admin user
    A(T(15, 9, 4), 'CreateUser', 'iam', 'us-east-1', `user/${BACKDOOR}`);
    A(T(15, 9, 21), 'AttachUserPolicy', 'iam', 'us-east-1', `user/${BACKDOOR} policy/AdministratorAccess`);
    A(T(15, 9, 40), 'CreateAccessKey', 'iam', 'us-east-1', `user/${BACKDOOR}`, { detail: `NewKey=${BKEY}` });

    // switch to the new identity, from a second IP
    const B = (sec, event, service, region, resource, extra) => ct(sec, BACKDOOR, event, service, ATK2, UA.atk, region, resource, Object.assign({ access_key: BKEY }, extra || {}));
    B(T(15, 12, 2), 'GetCallerIdentity', 'sts', 'us-east-1');
    B(T(15, 13, 15), 'DescribeTrails', 'cloudtrail', 'us-east-1');
    B(T(15, 13, 40), 'StopLogging', 'cloudtrail', 'us-east-1', 'trail/org-trail', { error: 'AccessDenied (blocked by organization SCP)' });
    B(T(15, 14, 2), 'DeleteDetector', 'guardduty', 'us-east-1', 'detector/4ec7…', { error: 'AccessDenied (blocked by organization SCP)' });

    // S3 theft
    const LOOT = 'qsm-subscriber-exports';
    B(T(15, 16, 1), 'ListObjectsV2', 's3', 'us-east-1', LOOT, { bucket: LOOT });
    let t = T(15, 16, 20);
    for (let k = 0; k < 318; k++) {
      B(t, 'GetObject', 's3', 'us-east-1', `${LOOT}/exports/${2024 + Math.floor(k / 120)}/subscribers-${String(k + 1).padStart(4, '0')}.csv.gz`, { bucket: LOOT });
      t += between(1, 4);
    }

    // crypto mining in a region the company never uses
    const R = 'ap-southeast-2';
    B(T(15, 38, 10), 'CreateKeyPair', 'ec2', R, 'key-pair/qsm-maint');
    B(T(15, 38, 31), 'CreateSecurityGroup', 'ec2', R, 'sg-maint');
    B(T(15, 38, 44), 'AuthorizeSecurityGroupIngress', 'ec2', R, 'sg-maint 0.0.0.0/0:22');
    for (let k = 0; k < 6; k++) B(T(15, 39, 30) + k * 14, 'RunInstances', 'ec2', R, `instance/i-0${(0xa1c3f00 + k * 977).toString(16)} c5.24xlarge`);

    return log.finish();
  }

  HUNT.registerCase({
    id: 'QSM-2026-0722',
    slug: 'key-leak',
    title: 'Key Leak',
    org: ORG,
    DATE,
    difficulty: 'Advanced',
    est: '45–70 min',
    tagline: 'A secret-scanning alert, an AWS bill climbing by the minute, and six huge servers nobody launched. Trace the cloud breach.',
    learn: [
      'Read AWS CloudTrail',
      'Trace a leaked access key to its source',
      'Spot attacker recon API calls',
      'Find backdoor IAM users and admin grants',
      'Catch attempts to disable logging',
      'Detect mass S3 downloads',
    ],
    sources: ['cloudtrail', 'github'],
    briefing:
      'Wednesday, July 22, 4:10 PM. GitHub sent a secret-scanning alert this afternoon, and AWS Cost Anomaly Detection just flagged a spike in a region nobody uses. ' +
      'You have the day\'s CloudTrail and the GitHub organization audit log. Work out whose key leaked, what the attacker did with it, and what they took.',
    placeholder: 'source=cloudtrail | stats count by user, src_ip   |   press / to focus',
    examples: [
      ['source=cloudtrail | stats count by user, src_ip, user_agent', 'Who calls AWS, from where, and with which tools?'],
      ['source=cloudtrail error!=- | table time user event error', 'Failed API calls can be the most interesting ones.'],
      ['source=cloudtrail service=iam | table time user event resource', 'Every identity change today.'],
      ['source=cloudtrail | stats count by region', 'Which regions does the company actually use?'],
      ['source=github | stats count by action', 'What happened in GitHub today?'],
    ],
    fields: {
      cloudtrail: 'user, event (API call), service, src_ip, user_agent, region, resource, bucket, access_key, error, detail',
      github: 'actor, action, repo, detail, src_ip',
    },
    build,
    QUESTIONS: [
      {
        id: 'q1', title: 'Whose key', norm: 'user', hash: 'e3988ebd',
        prompt: 'An attacker used a real employee\'s access key from an unfamiliar IP. Whose IAM user was it?',
        hint: 'Normal users stick to a couple of IPs and familiar tools. source=cloudtrail | stats count by user, src_ip, user_agent . Look for a hosting IP and a user agent from an attacker distro.',
        mitre: 'T1078.004 · Valid Accounts: Cloud Accounts',
        explain: 'n.ferreira\'s key showed up from 198.51.100.201 with a Boto3 client on Kali Linux, minutes after it became public. She uses the AWS CLI from her VPN address.',
      },
      {
        id: 'q2', title: 'How it leaked', norm: 'file', hash: '6c9dccfd',
        prompt: 'The key ended up in a public GitHub repo. Which file was it in?',
        hint: 'source=github repo=quillstone/podcast-uploader | table time actor action detail',
        mitre: 'T1552.001 · Unsecured Credentials: Credentials In Files',
        explain: 'The repo was switched from private to public, then a commit included .env. Bots scan GitHub for keys around the clock. This one was used 4 minutes after the push.',
      },
      {
        id: 'q3', title: 'Recon', norm: 'text', hash: 'b2639d16',
        prompt: 'What was the very first API call the attacker made? (It\'s AWS\'s version of "whoami".)',
        hint: 'source=cloudtrail src_ip=198.51.100.201 | head 3 . Results are sorted by time.',
        mitre: 'T1087.004 · Account Discovery: Cloud Account',
        explain: 'GetCallerIdentity tells a stolen key\'s owner who they are and which account they\'re in. It needs no permissions, so it\'s almost always first. Then come ListBuckets, ListUsers and policy checks to see how powerful the key is.',
      },
      {
        id: 'q4', title: 'Backdoor', norm: 'text', hash: '8bc8e413',
        prompt: 'The attacker created their own IAM user to keep access. What is it called?',
        hint: 'source=cloudtrail event=CreateUser . One of them was an approved change by the ops team.',
        mitre: 'T1136.003 · Create Account: Cloud Account',
        explain: 'aws-support-sync sounds official on purpose. It got AdministratorAccess and its own access key, so revoking n.ferreira\'s key alone would not have kicked the attacker out.',
      },
      {
        id: 'q5', title: 'Blinding the defenders', norm: 'text', hash: 'f3d47164',
        prompt: 'With the new user, the attacker tried to switch off CloudTrail logging. Which API call?',
        hint: 'source=cloudtrail service=cloudtrail, or look at calls that failed: source=cloudtrail error!=-',
        mitre: 'T1562.008 · Impair Defenses: Disable or Modify Cloud Logs',
        explain: 'StopLogging and DeleteDetector (GuardDuty) were both blocked by an organization service control policy. That guardrail is why you still have logs to investigate.',
      },
      {
        id: 'q6', title: 'What they took', norm: 'text', hash: '6950fdfe',
        prompt: 'Which S3 bucket did the attacker download data from?',
        hint: 'source=cloudtrail user=aws-support-sync event=GetObject | stats count by bucket',
        mitre: 'T1530 · Data from Cloud Storage',
        explain: '318 subscriber export files were downloaded in about 15 minutes. Subscriber data means personal information, so legal and notification duties likely apply.',
      },
      {
        id: 'q7', title: 'Mining in the dark', norm: 'text', hash: 'c887f5ae',
        prompt: 'The attacker launched expensive servers in a region the company never uses. Which region?',
        hint: 'source=cloudtrail event=RunInstances | stats count by region . Compare with | stats count by region over everything.',
        mitre: 'T1496 · Resource Hijacking',
        explain: 'Six c5.24xlarge instances (96 vCPUs each) in Sydney, behind an SSH-open security group. Attackers pick unused regions hoping nobody looks there. Deny unused regions with an SCP.',
      },
      {
        id: 'q8', title: 'Second address', norm: 'ip', hash: '09341483',
        prompt: 'After creating the backdoor user, the attacker switched to a different IP address. What was it?',
        hint: 'source=cloudtrail user=aws-support-sync | stats count by src_ip',
        mitre: 'T1078.004 · Valid Accounts: Cloud Accounts',
        explain: 'Changing identity and address makes the activity look unrelated at a glance. The new access key ID created at 15:09 is what ties them together.',
      },
    ],
    DETECTIONS: [
      {
        id: 'd1', title: 'Admin granted to a user',
        prompt: 'Write a rule that alerts when anyone attaches AdministratorAccess to an IAM user, without flagging other policy changes.',
        hint: 'Match the API call and what it attached (in the resource field).',
        truth: (e) => e.source === 'cloudtrail' && e.event === 'AttachUserPolicy' && /AdministratorAccess/.test(e.resource),
        iocs: ['aws-support-sync', '198.51.100.201', 'n.ferreira'],
        example: 'source=cloudtrail event=AttachUserPolicy resource="*AdministratorAccess*"',
        explain: 'Full admin on a long-lived IAM user should almost never happen. When it does, someone should confirm it the same day.',
      },
      {
        id: 'd2', title: 'Logging tampering',
        prompt: 'Write a rule that catches attempts to turn off CloudTrail or GuardDuty, whether or not they succeed.',
        hint: 'List the destructive API names with OR: source=cloudtrail event=StopLogging OR source=cloudtrail event=...',
        truth: (e) => e.source === 'cloudtrail' && ['StopLogging', 'DeleteTrail', 'UpdateTrail', 'DeleteDetector'].includes(e.event),
        iocs: ['aws-support-sync', '198.51.100.202'],
        example: 'source=cloudtrail event=StopLogging OR source=cloudtrail event=DeleteTrail OR source=cloudtrail event=DeleteDetector',
        explain: 'A failed attempt is just as worth an alert: it means someone with stolen access is testing what they can get away with.',
      },
      {
        id: 'd3', title: 'Mass S3 download',
        prompt: 'Write a rule that catches one identity downloading an unusual number of objects from a bucket, without flagging the nightly media batch job.',
        hint: 'Count GetObject per user and bucket and choose a threshold above normal batch work: | stats count by user, bucket | search count>=...',
        truth: (e) => e.source === 'cloudtrail' && e.event === 'GetObject' && e.user === 'aws-support-sync',
        iocs: ['aws-support-sync', 'qsm-subscriber-exports', '198.51.100.202'],
        example: 'source=cloudtrail event=GetObject | stats count by user, bucket | search count>=100',
        explain: 'Volume per identity and bucket catches bulk theft. In production, baseline each identity and bucket separately rather than using one fixed number.',
      },
    ],
    REPORT_FACTS: [
      { label: 'Explains how the key leaked', any: ['.env', 'github', 'public repo'] },
      { label: 'Names the backdoor user', any: ['aws-support-sync'] },
      { label: 'Mentions the logging tampering', any: ['stoplogging', 'cloudtrail', 'guardduty'] },
      { label: 'Names what data was taken', any: ['qsm-subscriber-exports', 'subscriber'] },
      { label: 'Covers the crypto instances', any: ['ap-southeast-2', 'sydney', 'instances', 'mining'] },
    ],
    CHAIN: [
      ['14:52', 'podcast-uploader repo made public', null, 'Misconfiguration: private code made public'],
      ['15:01', 'Commit pushes .env containing n.ferreira\'s AWS key', 'q2'],
      ['15:05', 'Key used from 198.51.100.201: GetCallerIdentity, ListBuckets, ListUsers', 'q3'],
      ['15:09', 'Backdoor user aws-support-sync gets AdministratorAccess and a key', 'q4'],
      ['15:13', 'StopLogging and DeleteDetector attempted, blocked by SCP', 'q5'],
      ['15:16', '318 subscriber exports downloaded from S3', 'q6'],
      ['15:39', 'Six c5.24xlarge instances launched in ap-southeast-2', 'q7'],
    ],
    response: [
      'Deactivate n.ferreira\'s leaked key and delete user aws-support-sync and its key; check for any other new users, roles or keys.',
      'Terminate the instances, key pair and security group in ap-southeast-2; deny unused regions with an SCP.',
      'Make the repo private, remove .env from git history, and move credentials to a secrets manager or short-lived roles.',
      'Treat subscriber data as breached: involve legal, review the downloaded files, and prepare notifications.',
      'Alert on admin policy attachments, logging changes and GetObject spikes; enable GuardDuty and S3 data events everywhere.',
    ],
  });
})(typeof window !== 'undefined' ? window : globalThis);
