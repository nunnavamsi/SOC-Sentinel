"""SOC Sentinel: synthetic, standalone 45-day lab curriculum. No live targets."""
import json
from pathlib import Path
L=[]
def q(prompt, opts, answer, why):
    return dict(prompt=prompt,options=opts.split('|'),answer=answer,why=why)
def add(title, tool, brief, cols, raw, search, evidence, config, quiz, interview, ticket, diagram=''):
    cols=cols.split()
    rows=[]
    for i,line in enumerate(raw.strip().splitlines(),1):
        if not line.strip(): continue
        vals=line.strip().split('|')
        assert len(vals)==len(cols),(title,line,cols)
        rows.append(dict(id=f'E{i:02}',**dict(zip(cols, vals))))
    # search = prompt, field constraints, optional group or minute, expected format
    prompt,where,group=search
    fields={k:v for k,v in where.items()}
    assert all(k in cols for k in fields)
    result=[r for r in rows if all(r[k]==v for k,v in fields.items())]
    assert result,(title,fields)
    counts={}
    if group:
        for r in result:
            key=r['time'][:5] if group=='minute' else r[group]
            counts[key]=counts.get(key,0)+1
    e_prompt,e_ids,e_why=evidence
    ids=[f'E{int(x):02}' for x in e_ids.split(',')]
    assert len(ids)==len(set(ids)) and all(x in [r['id'] for r in rows] for x in ids)
    assert len(quiz)==2 and len(interview)==2
    for item in [config]+quiz:
        assert 0<=item['answer']<len(item['options']) and len(item['options'])==len(set(item['options']))
    L.append(dict(day=len(L)+1,title=title,tool=tool,brief=brief,cols=cols,rows=rows,
      search=dict(prompt=prompt,where=fields,group=group,expected=[r['id'] for r in result],counts=counts),
      evidence=dict(prompt=e_prompt,ids=ids,why=e_why),config=config,quiz=quiz,
      interviews=[dict(prompt=a,model=b) for a,b in interview],ticket=ticket,diagram=diagram))

add('SOC shift: triage three alerts','Log desk',
'You have inherited a simulated morning shift. Distinguish an availability event, a suspicious identity pattern and an expected maintenance event before escalating anything.',
 'time source user host action result context', '''
08:00|Monitor|system|LAB-WEB01|service_check|down|No planned change
08:02|Identity|alex|LAB-WS01|login|failure|Five attempts from one unfamiliar source
08:03|Identity|alex|LAB-WS01|login|success|Same unfamiliar source; user normally in office
08:04|Change|backupsvc|LAB-SRV01|backup|success|Approved schedule CHG-017
08:06|Monitor|system|LAB-WEB01|service_check|down|Customer app remains unavailable
08:09|Monitor|system|LAB-WEB01|service_check|up|Recovered after on-call fix
''', ('Find all identity alert records; include both outcomes.',{'source':'Identity'},''),
 ('Mark the two events that together warrant checking possible credential misuse.','2,3','Repeated failures followed by a success from the same unfamiliar source warrant investigation, not a declaration of compromise.'),
 q('Choose the first response to the identity alert.','Close immediately|Investigate identity context and establish impact|Reset every account without approval',1,'Triage verifies scope and context before containment.'),
 [q('Which records relate to availability?','Service check down/up|Backup success only|Identity failure only',0,'Availability concerns access to working services.'),q('What status should suspicious login evidence receive now?','Confirmed malware|Benign without review|Suspicious; investigation required',2,'The evidence supports suspicion, not proof.')],
 [('What is the L1 analyst’s job here?','Validate alerts, collect evidence, assign severity using policy and escalate with a concise ticket.'),('How would you distinguish an alert from an incident?','An alert is a signal; an incident is a validated harmful or policy-violating event supported by evidence.')],
 'Write a short escalation ticket for alex. Include source, time window, affected host, what is known, what is unknown and a proposed next step.','Monitor → Log desk → L1 triage → Escalation')

add('Windows authentication: failed versus successful','Windows Event Viewer',
'Investigate the LAB-SRV01 authentication trail. Multiple unrelated logon types appear in the same simulated Security log.',
 'time event logon user host src result', '''
09:00:00|4625|2|lee|LAB-WS02|local|failure
09:00:15|4624|2|lee|LAB-WS02|local|success
09:03:00|4624|3|shareuser|LAB-FILE01|192.0.2.20|success
09:03:50|4625|3|guest|LAB-FILE01|192.0.2.30|failure
09:05:00|4624|5|svc_backup|LAB-SRV01|local|success
09:06:00|4624|7|sam|LAB-WS01|local|success
09:10:00|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:04|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:08|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:12|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:16|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:20|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:24|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:28|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:32|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:36|4625|10|alex|LAB-SRV01|198.51.100.25|failure
09:10:40|4624|10|alex|LAB-SRV01|198.51.100.25|success
09:12:00|4634|10|alex|LAB-SRV01|198.51.100.25|logoff
09:13:00|4624|7|lee|LAB-WS02|local|success
09:14:00|4624|3|shareuser|LAB-FILE01|192.0.2.20|success
09:15:00|4624|5|svc_backup|LAB-SRV01|local|success
''', ('Filter failed Remote Desktop logons only (neither local failures nor successes).',{'event':'4625','logon':'10'},''),
 ('Mark the first and last failed attempt and the immediately following successful logon; these are the three timeline anchors.','7,16,17','The same source/account/host produced 10 type-10 failures in 36s and a success four seconds later.'),
 q('What should the analyst do with alex’s result?','Escalate as suspected unauthorized login with evidence|Confirm account theft immediately|Ignore because a successful logon followed',0,'Investigate; success does not prove account compromise.'),
 [q('Which field identifies a remote interactive logon?','4624 always means RDP|Logon type 10|Logon type 5',1,'Type 10 is RemoteInteractive; event ID distinguishes outcomes.'),q('Which event indicates a failed logon?','4634|4624|4625',2,'4625 is failed account logon.')],
 [('What do 4624 and 4625 mean?','Successful and failed account logon, respectively; interpret with logon type, source and target.'),('What would you collect next?','Target account, source, time window, MFA/identity context, asset role, session activity and user confirmation.')],
 'Record account, source IP, host, exact failure count and time range, successful event, and next steps. Avoid calling it proven compromise.','Remote client → Windows host → Security log')

add('Network map: address and gateway puzzle','Network map',
'Help the simulated helpdesk isolate a connectivity failure. A small lab has two LANs. Host addresses are illustrative only.',
 'time device address mask gateway zone result', '''
10:00|LAB-PC01|192.0.2.10|/24|192.0.2.1|A|ok
10:00|LAB-PC02|192.0.2.11|/24|192.0.2.1|A|ok
10:00|LAB-RTR-A|192.0.2.1|/24|none|A|ok
10:00|LAB-PC03|198.51.100.10|/24|198.51.100.1|B|ok
10:00|LAB-PC04|198.51.100.11|/24|192.0.2.1|B|unreachable
10:00|LAB-RTR-B|198.51.100.1|/24|none|B|ok
''', ('Display all devices in LAN B, including its router.',{'zone':'B'},''),
 ('Select the misconfigured host and the router that supplies the correct gateway.','5,6','LAB-PC04 uses a gateway outside its /24. LAB-RTR-B has the local router address.'),
 q('Configure the simulated LAB-PC04 default gateway.','192.0.2.1|198.51.100.11|198.51.100.1',2,'A default gateway generally belongs to the local subnet.'),
 [q('Which host shares LAB-PC01’s /24?','LAB-PC02|LAB-PC03|LAB-PC04',0,'Their first 24 address bits match.'),q('Which device forwards traffic between these LANs?','Switch-only port|Router|Keyboard',1,'The router performs inter-network forwarding.')],
 [('What is a default gateway?','The next-hop router used for destinations outside the local network.'),('How does a subnet mask help an analyst?','It identifies the network prefix and whether endpoints are local or remote.')],
 'Document the wrong gateway, correct value, impact and a safe simulated troubleshooting plan.','LAN A [PC01 · PC02] ⇄ ROUTER ⇄ LAN B [PC03 · PC04]')

add('Protocols and destination ports','Network flows',
'A simulated application owner asks which connections are expected for browser traffic and DNS, and which require review.',
 'time src dst port proto app action', '''
11:00|192.0.2.5|198.51.100.53|53|UDP|DNS|allow
11:01|192.0.2.5|198.51.100.80|443|TCP|HTTPS|allow
11:02|192.0.2.5|198.51.100.80|80|TCP|HTTP|allow
11:03|192.0.2.5|203.0.113.10|22|TCP|SSH|deny
11:04|192.0.2.5|203.0.113.10|3389|TCP|RDP|deny
11:05|192.0.2.5|198.51.100.53|53|TCP|DNS|allow
''', ('Find the flows blocked by the security policy.',{'action':'deny'},''),
 ('Select the two DNS flows, demonstrating that DNS may use either transport.','1,6','Both have destination port 53 and DNS labels, despite different transport protocols.'),
 q('Which policy allows normal HTTPS to the approved web endpoint in this synthetic network?','Allow UDP 443 to every host|Allow TCP 443 only to approved web destination|Allow all ports to any destination',1,'A scoped rule meets the stated requirement without widening access.'),
 [q('TCP destination 22 commonly corresponds to which service?','DNS|HTTP|SSH',2,'SSH commonly uses TCP 22.'),q('What determines a flow’s transport here?','The proto field|The destination IP alone|The timestamp',0,'The protocol field identifies TCP or UDP.')],
 [('When is UDP appropriate?','For applications that prefer datagrams and handle reliability as needed, such as many DNS queries.'),('Why is port alone insufficient for application identification?','Services can use nonstandard ports and traffic may be tunneled; contextual or protocol evidence matters.')],
 'Describe the blocked remote access attempts and expected browser/DNS traffic. Specify what owner context should be checked.','Client → DNS resolver / Web service / Blocked remote service')

add('Wireshark: inspect a decoded packet capture','Wireshark',
'Explore a predecoded synthetic packet capture. No packet capture happens on your device. Identify the DNS resolution pair and isolate retransmission-like evidence.',
 'time src dst proto transport port flag detail', '''
12:01:00|192.0.2.5|198.51.100.53|DNS|UDP|53|query|learn.example A
12:01:01|198.51.100.53|192.0.2.5|DNS|UDP|53|reply|learn.example 198.51.100.80
12:01:02|192.0.2.5|198.51.100.80|TCP|TCP|443|SYN|seq=0
12:01:03|198.51.100.80|192.0.2.5|TCP|TCP|443|SYN-ACK|seq=0 ack=1
12:01:04|192.0.2.5|198.51.100.80|TCP|TCP|443|ACK|ack=1
12:01:05|192.0.2.5|198.51.100.80|TLS|TCP|443|hello|client hello
12:01:10|192.0.2.5|203.0.113.10|TCP|TCP|80|SYN|seq=0
12:01:12|192.0.2.5|203.0.113.10|TCP|TCP|80|SYN|seq=0 retry
''', ('Use a display filter to show DNS packets only.',{'proto':'DNS'},''),
 ('Mark the SYN, SYN-ACK and ACK of the HTTPS connection, not the TLS hello.','3,4,5','These three packets are the TCP three-way handshake.'),
 q('Set a display filter to isolate the two port-80 TCP SYN records.','tcp.port == 80|dns|tcp.port == 443',0,'The synthetic capture contains two port-80 records, both SYNs.'),
 [q('Which packet contains the answer to the DNS query?','E01|E02|E06',1,'The reply provides the resolved address.'),q('What can repeated SYN packets without SYN-ACK indicate?','Confirmed credential theft|Guaranteed malware|A possible connection problem',2,'It can reflect packet loss, filtering or an unavailable service.')],
 [('What does a display filter do?','It limits visible packets after capture; it does not change the stored capture.'),('What can you infer from TLS ClientHello metadata?','Connection initiation and some exposed negotiation metadata, not encrypted application contents.')],
 'Reconstruct the resolution and TCP handshake; separately document the unanswered SYNs without overclaiming.','DNS query ↔ DNS reply → TCP handshake → TLS')

add('Linux authentication: SSH and sudo','Linux auth logs',
'A Linux jump host records simulated auth and sudo events. Separate a normal admin session from repeated failed SSH logons.',
 'time service user host src outcome detail', '''
13:00|sshd|admin|LAB-LNX01|192.0.2.40|accepted|publickey
13:02|sudo|admin|LAB-LNX01|local|allowed|approved patch task
13:05|sshd|root|LAB-LNX01|203.0.113.9|failed|invalid user
13:06|sshd|root|LAB-LNX01|203.0.113.9|failed|invalid user
13:07|sshd|root|LAB-LNX01|203.0.113.9|failed|invalid user
13:09|sshd|analyst|LAB-LNX01|192.0.2.41|accepted|publickey
13:11|sudo|analyst|LAB-LNX01|local|denied|not in sudoers
''', ('Filter only failed SSH records.',{'service':'sshd','outcome':'failed'},''),
 ('Select all repeated failed root login attempts; leave unrelated sudo denial out.','3,4,5','The source and user repeat; this is a login pattern separate from the sudo policy denial.'),
 q('Choose a safe initial SOC response.','Run commands on the remote source|Collect source/time/account and verify SSH policy|Disable all lab servers',1,'Scope the pattern and investigate the affected host; do not interact with the source.'),
 [q('Which field shows a successfully authenticated SSH session?','failed|denied|accepted',2,'The accepted SSH outcome indicates authentication success.'),q('What does a sudo denial tell you here?','Privilege request denied; not an SSH login failure|The user is definitely compromised|The server is offline',0,'It is a privilege authorization event.')],
 [('What are common Linux authentication log sources?','Distribution-dependent auth logs or systemd journal for authentication and sudo events.'),('What is the difference between sshd and sudo?','sshd handles secure remote sessions; sudo governs authorized elevation on the host.')],
 'Summarize the source, affected host, failures, no observed follow-up success in this sample, and a next step.','SSH client → sshd → auth log; local user → sudo')

add('Week 1 practical: triage mixed evidence','Log desk',
'Three simulated incidents were merged into one export. Build a defensible case for the only sequence showing repeated access failures followed by access.',
 'time source caseid user host src action result', '''
14:00|Firewall|NET-7|none|LAB-FW|203.0.113.20|connect|deny
14:01|Windows|AUTH-8|mia|LAB-WS07|local|login|failure
14:02|Windows|AUTH-8|mia|LAB-WS07|local|login|success
14:03|Linux|AUTH-9|dev|LAB-LNX01|198.51.100.24|ssh|failure
14:04|Linux|AUTH-9|dev|LAB-LNX01|198.51.100.24|ssh|failure
14:05|Linux|AUTH-9|dev|LAB-LNX01|198.51.100.24|ssh|success
14:06|Change|AUTH-8|mia|LAB-WS07|local|user_confirmation|expected
14:07|Firewall|NET-7|none|LAB-FW|203.0.113.20|connect|deny
''', ('Find records belonging to AUTH-9.',{'caseid':'AUTH-9'},''),
 ('Mark every event in the repeated failure and eventual success chain.','4,5,6','AUTH-9 is the repeated remote authentication sequence; AUTH-8 has expected local confirmation.'),
 q('Which case should be escalated for investigation first on the supplied evidence?','AUTH-8, confirmed normal|NET-7, denied without impact|AUTH-9, repeated failures then success',2,'Prioritize possible authenticated access while validating the context.'),
 [q('Why is the blocked traffic not automatically a compromise?','A denial records enforcement, not successful access|Firewalls never alert|A denial proves malware',0,'Blocked connections do not by themselves demonstrate compromise.'),q('Which record helps downgrade the expected local login?','E01|E07|E06',1,'The explicit user confirmation is contextual evidence.')],
 [('How do you prioritize alerts with limited evidence?','Compare potential impact, successful access, confidence, affected assets and corroboration.'),('What is a useful escalation?','A factual concise timeline with impact, uncertainty, supporting records and requested next action.')],
 'Write a complete L1 ticket for AUTH-9 and state why the other two cases are lower priority.','3 alerts → triage → choose highest-priority case')

add('Log literacy: normalize timestamps and fields','Normalization workbench',
'An ingestion pipeline received synthetic events in UTC and IST. Compare the common normalized fields and determine whether one event is late-arriving rather than later-occurring.',
 'time origin eventtime zone arrival user action', '''
09:00|Windows|03:30|UTC|09:00:05|ana|login_failure
09:01|Proxy|09:01|IST|09:01:02|ana|request
09:02|Identity|03:32|UTC|09:09:00|ana|login_success
09:04|DNS|09:04|IST|09:04:02|ana|resolve
09:09|Monitor|09:09|IST|09:09:03|system|ingestion_delay
''', ('Show the source records supplied in UTC.',{'zone':'UTC'},''),
 ('Select the delayed identity event and the ingestion-delay notice.','3,5','The success event occurred at 09:02 IST but was ingested at 09:09; preserve both times.'),
 q('Choose the normalized IST value for the 03:32 UTC event.','03:32|08:32|09:02',2,'UTC + 05:30 equals 09:02 IST.'),
 [q('Which column represents the normalized event occurrence time?','time|arrival|origin',0,'The time column is the normalized occurrence time.'),q('Should an arrival delay reorder the true event timeline?','Yes, always|No; retain event and ingestion times separately|Delete all late events',1,'Investigation timelines should use event time with clock and delay caveats.')],
 [('Why normalize fields?','To compare common attributes such as event time, account, host and result across sources.'),('What is the difference between event time and ingestion time?','When the source event happened versus when the collector received it.')],
 'Report the delayed record and how the timeline should be ordered. Record timezone and preserve evidence of arrival.','Raw UTC / IST → normalize → event timeline')

add('Password guessing versus password spraying','Identity log desk',
'Identity telemetry contains two patterns and one normal login. Determine whether the broad pattern targets many accounts from one source.',
 'time src user host result mfa', '''
10:00|203.0.113.11|dev01|LAB-ID|failure|not_reached
10:01|203.0.113.11|dev01|LAB-ID|failure|not_reached
10:02|203.0.113.11|dev01|LAB-ID|failure|not_reached
10:03|198.51.100.22|alex|LAB-ID|failure|not_reached
10:04|198.51.100.22|mia|LAB-ID|failure|not_reached
10:05|198.51.100.22|sam|LAB-ID|failure|not_reached
10:06|198.51.100.22|lee|LAB-ID|failure|not_reached
10:07|192.0.2.40|ana|LAB-ID|success|passed
''', ('Find all failures from the source that targets four distinct users; group by user.',{'src':'198.51.100.22','result':'failure'},'user'),
 ('Select the broad cross-account pattern, excluding repeated attempts against dev01.','4,5,6,7','The same source produces one failure for each of four accounts; this resembles spraying but passwords themselves are not visible.'),
 q('Set a simulated rule for the observed broad pattern.','One failure on any account|At least 4 distinct users with failures from the same source in the lab window|Only successful MFA',1,'Distinct-account count targets the broad pattern while preserving observed context.'),
 [q('Which sample indicates repeated guessing against one account?','E01–E03|E04–E07|E08',0,'The repeated dev01 attempts are a single-user pattern.'),q('Which control strengthens protection against stolen passwords?','Disable all logs|Expose identity endpoints|MFA',2,'MFA adds another authentication factor.')],
 [('How do brute force and spraying differ?','Repeated attempts against one account versus fewer attempts across many accounts.'),('Can logs prove the same password was tried?','Typically not; infer only the observed pattern unless separate evidence exists.')],
 'Compare both source patterns, distinct account count, result and whether any success is seen for them.','Source A → one user × 3; Source B → four distinct users')

add('Firewall, IDS and IPS: match the action','Control simulator',
'A simulated network stack reports the same traffic through firewall, detection and prevention components. Determine which records show enforcement.',
 'time device src dst proto port event action', '''
11:00|Firewall|192.0.2.10|198.51.100.50|TCP|443|policy_match|allow
11:01|IDS|203.0.113.10|198.51.100.50|TCP|80|signature_match|alert
11:02|IPS|203.0.113.10|198.51.100.50|TCP|80|signature_match|block
11:03|Firewall|203.0.113.10|198.51.100.50|TCP|22|policy_match|deny
11:04|IDS|192.0.2.11|198.51.100.50|TCP|443|baseline_match|observe
''', ('Show all signature-match entries; compare actions.',{'event':'signature_match'},''),
 ('Select the records showing actual traffic rejection, not merely a detection alert.','3,4','IPS block and firewall deny are enforcement actions; IDS alert alone is not.'),
 q('Configure an alert-only test for a new signature while validating false positives.','Set IDS to alert only|Set whole firewall to allow any|Disable logging',0,'Alert-only monitoring provides validation without prematurely blocking legitimate traffic.'),
 [q('Which component raised the nonblocking alert?','Firewall|IPS|IDS',2,'The IDS signature event action is alert.'),q('What additional evidence is needed before calling it compromise?','None, any alert proves it|Successful target activity or other corroboration|Only the port number',1,'Signature matching and block events do not prove impact.')],
 [('How do IDS and IPS differ?','IDS detects/alerts; IPS can actively block when configured inline.'),('Why correlate firewall and IDS logs?','To know whether suspicious traffic was allowed, detected, blocked, or reached assets.')],
 'Describe the signature, affected destination, action differences, and evidence still needed.','Firewall → IDS observer → IPS enforcement → Lab service')

add('DNS and proxy: correlate a domain chain','Network log desk',
'A synthetic endpoint made DNS requests and web proxy connections. A case references a reserved demonstration domain listed by a fictional threat-intel feed.',
 'time source host domain dst action result', '''
12:00|DNS|LAB-WS02|docs.example|198.51.100.80|query|allowed
12:01|Proxy|LAB-WS02|docs.example|198.51.100.80|GET|allowed
12:02|DNS|LAB-WS02|sync-alert.example|203.0.113.30|query|allowed
12:03|Proxy|LAB-WS02|sync-alert.example|203.0.113.30|GET|blocked
12:04|Intel|feed|sync-alert.example|203.0.113.30|indicator|listed
12:05|DNS|LAB-WS05|updates.example|198.51.100.90|query|allowed
''', ('Find every record for the domain listed as an indicator.',{'domain':'sync-alert.example'},''),
 ('Mark the endpoint’s DNS query, proxy action and intel match as one correlated chain.','3,4,5','The domain resolved, but the proxy blocked the later request; the fictional feed supplies the indicator.'),
 q('How would you configure a temporary simulated proxy rule?','Allow all domains|Block every DNS request|Block only the validated indicator domain pending review',2,'Apply scoped controls after validation rather than disrupting unrelated services.'),
 [q('Does DNS resolution prove data transfer?','No|Yes|Only at night',0,'A lookup is not an application connection or transfer.'),q('Which record has the proxy decision?','E03|E04|E05',1,'The proxy reports blocked.')],
 [('What can DNS logs reveal?','Queries, names, answers, source devices and timings; limited evidence of application impact.'),('How can a proxy log strengthen a DNS finding?','It records actual web requests and their outcomes, allowing correlation by host, domain and time.')],
 'Write a chain of observed events, note the block, and propose verification of endpoint activity.','DNS lookup → proxy request → block + intel lookup')

add('EDR: trace a process tree','Windows process explorer',
'An endpoint alert suggests unexpected child-process behavior. These are inert synthetic process names and metadata, not executable commands.',
 'time host event pid parent image signer action', '''
13:00|LAB-WS03|4688|100|50|explorer.exe|trusted|start
13:01|LAB-WS03|4688|210|100|office.exe|trusted|start
13:02|LAB-WS03|4688|311|210|unknown-helper.exe|unknown|start
13:03|LAB-WS03|EDR|311|210|unknown-helper.exe|unknown|blocked
13:04|LAB-WS03|4688|412|100|notepad.exe|trusted|start
13:05|LAB-WS04|4688|510|51|update.exe|trusted|start
''', ('Find all entries concerning the unknown helper image.',{'image':'unknown-helper.exe'},''),
 ('Select the parent launch, child creation and EDR blocking event for the suspicious process.','2,3,4','PID 210 starts the child 311; the EDR later blocks that same process.'),
 q('Pick the evidence to preserve first in a simulated EDR console.','Only the computer name|Process tree, hashes if available, event timing and block result|The user’s unrelated private files',1,'Relevant process metadata supports investigation without collecting unrelated records.'),
 [q('What does Windows event 4688 report?','Logoff|Account lockout|New process creation',2,'4688 is a process creation audit event.'),q('What links E03 to E02?','Parent PID 210|Different host|Same timestamp exactly',0,'Parent PID 210 is the process relationship.')],
 [('How would you investigate a process tree?','Trace parent/child identifiers, image names, signatures, timings, user and EDR outcomes.'),('Why is an unsigned image not proof of malware?','Legitimate software can be unsigned; corroborate signatures, behavior, reputation and origin.')],
 'Summarize host, parent/child chain, blocking action, unknowns and follow-up.','explorer.exe (100) → office.exe (210) → unknown-helper.exe (311) [blocked]')

add('Phishing headers: identify authentication mismatch','Email header analyzer',
'Inspect synthetic message metadata only. All senders and domains are reserved examples. There are no attachments or clickable links.',
 'time message from_domain reply_domain spf dkim dmarc action', '''
14:00|M-101|finance.example|finance.example|pass|pass|pass|delivered
14:02|M-102|payroll.example|reply-check.example|fail|none|fail|quarantine
14:04|M-103|news.example|news.example|pass|pass|pass|delivered
14:06|M-104|alerts.example|support.example|pass|none|pass|delivered
14:08|M-105|payroll.example|payroll.example|pass|pass|pass|delivered
''', ('Filter messages with a failed DMARC result.',{'dmarc':'fail'},''),
 ('Mark the suspicious quarantined payroll impersonation candidate and the authenticated payroll comparator.','2,5','M-102 differs from the aligned, authenticated M-105 comparator; the mismatch and failure warrant investigation.'),
 q('Choose the safe handling action for M-102 in this training case.','Open the attachment on a personal machine|Release and forward it to all staff|Keep quarantined, verify sender through an independent channel and escalate',2,'Do not interact with suspicious content; validate via known trusted channels.'),
 [q('Which protocol evaluates sender-domain alignment with authentication results?','DMARC|TCP|DHCP',0,'DMARC uses SPF/DKIM authentication and alignment.'),q('Can a DMARC pass by itself prove a message is safe?','Yes, completely|No; a legitimate or attacker-controlled aligned domain can still send phishing|Only for payroll',1,'Authentication success does not establish intent.')],
 [('What header fields would you examine?','From, Reply-To, Received chain and SPF/DKIM/DMARC authentication results.'),('What is a safe first step after suspected phishing?','Preserve headers, avoid opening links/attachments, check scope and follow the reporting procedure.')],
 'Record message ID, sender/reply mismatch, authentication results, quarantine status and proposed independent verification.','Sender → mail gateway [SPF/DKIM/DMARC] → quarantine')

add('Week 2 practical: phishing to endpoint chain','Multi-source timeline',
'A simulated mailbox report and endpoint alert landed in separate tools. Correlate by identity and host rather than assuming every nearby event belongs to the incident.',
 'time source user host caseid event outcome', '''
15:00|Email|kim|LAB-MAIL|C14|suspect_message|delivered
15:02|Proxy|kim|LAB-WS06|C14|domain_request|allowed
15:03|EDR|kim|LAB-WS06|C14|child_process|blocked
15:04|Identity|kim|LAB-ID|C14|login_attempt|failure
15:05|Email|lee|LAB-MAIL|C99|newsletter|delivered
15:06|Change|admin|LAB-WS07|C88|patch|expected
15:07|Identity|kim|LAB-ID|C14|login_attempt|failure
''', ('Filter the correlated case C14 and group records by source.',{'caseid':'C14'},'source'),
 ('Select the three events connecting email delivery, proxy request and endpoint block.','1,2,3','These records create a plausible delivery → web request → endpoint alert chain.'),
 q('What is the next escalation request?','Close because EDR blocked|Ask incident response to assess the endpoint, mailbox and identity scope|Confirm data theft without evidence',1,'Multiple linked signals justify a coordinated investigation; compromise is not yet confirmed.'),
 [q('Which event is clearly unrelated to C14 by case identifier?','E05|E03|E02',0,'The newsletter has a separate identifier.'),q('What does child-process blocked prove?','All identity systems are safe|That the message was legitimate|The documented process action was blocked',2,'It establishes only that prevention outcome.')],
 [('How do you correlate logs from several tools?','Use normalized times, account, host, event identifiers and context; avoid relying on time alone.'),('What should you include in an incident handoff?','Observed sequence, scope, actions, evidence references, unknowns and requested next action.')],
 'Prepare a multi-source incident ticket, distinguish verified events from inferred links, and specify what remains unknown.','Email → Proxy → EDR → Identity')

add('Splunk lab: search indexes and sources','Splunk SPL simulator',
'An artificial index catalog includes Windows, proxy and system data. Retrieve the Windows events from the correct index and sourcetype.',
 'time index sourcetype host user event result', '''
09:00|security|WinEventLog:Security|LAB-W01|alex|4625|failure
09:01|network|proxy|LAB-PROXY|alex|web|allowed
09:02|security|WinEventLog:Security|LAB-W01|alex|4624|success
09:03|operations|syslog|LAB-LNX|system|service|ok
09:04|security|edr|LAB-W02|sam|process|blocked
09:05|security|WinEventLog:Security|LAB-W02|sam|4625|failure
''', ('Search index=security and the Windows Security sourcetype (both filters required).',{'index':'security','sourcetype':'WinEventLog:Security'},''),
 ('Mark the two Windows events from LAB-W01 that can be correlated as one authentication sequence.','1,3','The same user and host have failure then success within two minutes.'),
 q('Choose the index and source combination for the Windows log data.','index=network sourcetype=proxy|index=security sourcetype=WinEventLog:Security|index=operations sourcetype=syslog',1,'The dataset labels those Windows records with the security index and Security sourcetype.'),
 [q('Why constrain an index and sourcetype?','To avoid unrelated records and improve relevance|To modify underlying logs|To erase alerts',0,'Search constraints narrow the data.'),q('Which field identifies the endpoint in this dataset?','result|index|host',2,'The host field identifies the system.')],
 [('What is a Splunk index?','A logical storage/search grouping for ingested events.'),('What is a sourcetype?','A label identifying the event format and parsing context.')],
 'Document the search expression used and which records support the Windows login pattern.','Indexes → index/sourcetype search → relevant events')

add('Splunk lab: field filters and time scope','Splunk SPL simulator',
'You are investigating failed Linux logins, but the same user appears in proxy and identity logs. Build a narrow search using structured fields.',
 'time index sourcetype host user result action', '''
10:00|security|linux_auth|LAB-LNX01|dev|failure|ssh
10:01|security|windows_auth|LAB-WS01|dev|failure|login
10:02|network|proxy|LAB-PROXY|dev|blocked|GET
10:03|security|linux_auth|LAB-LNX01|dev|failure|ssh
10:04|security|linux_auth|LAB-LNX01|ops|success|ssh
10:05|security|linux_auth|LAB-LNX02|dev|success|ssh
10:06|security|linux_auth|LAB-LNX01|dev|failure|ssh
''', ('Find failed linux_auth records on LAB-LNX01 only.',{'sourcetype':'linux_auth','host':'LAB-LNX01','result':'failure'},''),
 ('Mark the three failures for dev on the jump host.','1,4,7','Structured fields distinguish these from a Windows failure and another host’s success.'),
 q('Which search is most relevant for the incident?','user=dev only|result=success only|sourcetype=linux_auth host=LAB-LNX01 result=failure',2,'Use source, host and outcome together.'),
 [q('Why include a time scope in a real SIEM search?','To concentrate on the relevant incident window|To delete history|To stop all ingestion',0,'A bounded time range improves relevance and performance.'),q('Can user=dev alone prove one sequence?','Yes|No; it spans different sources/hosts|Only in Splunk',1,'Identity alone does not establish same-system correlation.')],
 [('What is a field filter in SPL?','A condition on an extracted field such as host=LAB-LNX01.'),('How do you check a broad search result?','Confirm the time range, required fields, source context and data quality, then narrow.')],
 'Write the search and explain why the unrelated success and blocked proxy request were excluded.','Broad events → field filters → 3 relevant authentication failures')

add('Splunk lab: count by source with stats','Splunk SPL simulator',
'An authentication alert lists multiple source addresses. Group failures by source to distinguish concentration from isolated mistakes.',
 'time index src user host result', '''
11:00|security|198.51.100.40|alex|LAB-ID|failure
11:01|security|203.0.113.4|sam|LAB-ID|failure
11:02|security|198.51.100.40|alex|LAB-ID|failure
11:03|security|198.51.100.40|alex|LAB-ID|failure
11:04|security|192.0.2.2|lee|LAB-ID|success
11:05|security|203.0.113.5|mia|LAB-ID|failure
11:06|security|198.51.100.40|alex|LAB-ID|failure
11:07|security|198.51.100.40|alex|LAB-ID|success
''', ('Count failures grouped by src, using stats count by src.',{'result':'failure'},'src'),
 ('Mark the four failure records for the highest-count source, and no successful record.','1,3,4,7','The source 198.51.100.40 has four failures, compared with one each for other sources.'),
 q('What aggregation should the simulated panel use?','stats count by src|stats count by result only|Show source names without counts',0,'Grouped counts identify concentration by source.'),
 [q('What should the top source’s failure count be?','1|4|5',1,'E01, E03, E04 and E07 are failures; E08 is success.'),q('Does the count alone establish compromise?','Yes|Only if above one|No; inspect subsequent activity',2,'The grouped result is an investigation lead.')],
 [('How does stats count by src help?','It aggregates matching events by source and quantifies their volume.'),('What can be lost during aggregation?','Individual timestamps, raw context and event details; drill back into records.')],
 'Summarize the grouped counts, then record the later success separately as a follow-up investigation clue.','Raw events → filter failures → count by source')

add('Splunk lab: timechart burst detection','Splunk SPL simulator',
'A synthetic alert is based on failure frequency. Use one-minute buckets to identify the burst, not total count for the entire hour.',
 'time index user src result', '''
12:00:10|security|ana|192.0.2.4|failure
12:01:00|security|alex|203.0.113.50|failure
12:01:12|security|alex|203.0.113.50|failure
12:01:22|security|alex|203.0.113.50|failure
12:01:32|security|alex|203.0.113.50|failure
12:01:42|security|alex|203.0.113.50|success
12:02:10|security|sam|192.0.2.8|failure
12:03:11|security|sam|192.0.2.8|success
''', ('Count failed records per one-minute time bucket (timechart span=1m count).',{'result':'failure'},'minute'),
 ('Select every failure during the peak minute, not the success.','2,3,4,5','12:01 has four failures; the success falls in that minute but is not counted.'),
 q('Pick the threshold that flags only the demonstrated burst from these buckets.','At least 1 failure per minute|At least 4 failures per minute|At least 20 successes per minute',1,'Only the 12:01 bucket reaches four failures.'),
 [q('Which minute has the peak?','12:03|12:00|12:01',2,'Four matching failure events occur at 12:01.'),q('What does span=1m represent?','One-minute aggregation buckets|One month retention|One-minute network timeout',0,'It specifies the timechart bucket length.')],
 [('Why use timechart for login patterns?','It shows event frequencies over time, helping reveal bursts and changes.'),('How would you tune a burst rule?','Evaluate actual operational baselines, account/source groupings, windows, false positives and effectiveness.')],
 'Record the peak minute/count, later success, proposed threshold and tuning caveat.','Minute bins: compare volume, then drill down')

add('Splunk lab: correlate sources by case ID','Splunk SPL simulator',
'A synthetic investigation has a correlation identifier already assigned by the collector. Retrieve the full case and compare the source contributions.',
 'time index source caseid user host action', '''
13:00|mail|gateway|S19|jade|LAB-MAIL|message_delivered
13:01|network|proxy|S19|jade|LAB-W04|request_allowed
13:02|security|edr|S19|jade|LAB-W04|process_blocked
13:03|security|identity|S19|jade|LAB-ID|login_failure
13:04|mail|gateway|S20|lee|LAB-MAIL|message_delivered
13:05|security|identity|S21|jade|LAB-ID|mfa_success
13:06|network|proxy|S19|jade|LAB-W04|request_blocked
''', ('Search caseid=S19 across sources; group by source.',{'caseid':'S19'},'source'),
 ('Select the delivery, allowed proxy request and endpoint block that form the core chronological chain.','1,2,3','The case groups these events; the EDR action is corroborating context, not proof of a successful attack.'),
 q('Which correlation field is most direct in this exercise?','user only|index only|caseid',2,'The collector assigned caseid to related records.'),
 [q('Which source has two S19 events?','proxy|gateway|edr',0,'E02 and E07 are proxy records.'),q('Should S21 be merged solely because jade appears?','Yes|No; distinct case ID requires additional context|Always merge all identities',1,'Same user alone is insufficient.')],
 [('What is event correlation?','Linking related evidence across sources using reliable keys, time and context.'),('What is a limitation of case identifiers?','They rely on correct upstream grouping and should be validated with the raw evidence.')],
 'Write a case timeline with source counts, document the block and distinguish S21 as an unverified relationship.','Mail + proxy + EDR + identity → one case ID')

add('Splunk lab: build a focused dashboard panel','Splunk SPL simulator',
'A SOC lead requests a failure-by-host panel. An existing dashboard counts all outcomes, which hides the most affected host.',
 'time index host account result severity', '''
14:00|security|LAB-ID01|alex|failure|medium
14:01|security|LAB-ID01|alex|failure|medium
14:02|security|LAB-ID02|sam|success|info
14:03|security|LAB-ID01|mia|failure|medium
14:04|security|LAB-ID02|sam|failure|medium
14:05|security|LAB-ID02|sam|success|info
14:06|security|LAB-ID03|ops|success|info
''', ('Produce the panel data: failed events grouped by host.',{'result':'failure'},'host'),
 ('Select the matching failure records that should contribute to LAB-ID01’s bar.','1,2,4','The panel should show three failures on LAB-ID01, not all records.'),
 q('Configure the dashboard panel visualization.','Pie of all account names|Single total for all outcomes|Bar chart: host on category axis, failed count on value axis',2,'A grouped bar display clearly compares counts between hosts.'),
 [q('Which host shows three failures?','LAB-ID01|LAB-ID02|LAB-ID03',0,'E01, E02, E04 match the failure filter.'),q('What should click-through do?','Delete host events|Open underlying matching records|Silence all alerts',1,'Drilldown preserves traceability to source data.')],
 [('What makes an actionable SOC dashboard?','Clear scope, relevant metrics, visible units/time range and drilldowns to the original events.'),('Why do you avoid mixing success and failure in a fault panel?','Different outcomes answer different questions and can obscure the issue.')],
 'Describe the panel configuration, correct bar values, and what the on-call analyst should investigate first.','Events → filtered counts → dashboard bars → evidence drilldown')

add('Week 3 practical: Splunk investigation','Splunk SPL simulator',
'An unfamiliar source may have authenticated to a lab identity service. Produce a grouped search and reconstruct the critical sequence before writing a handoff.',
 'time index src user host action result', '''
15:00|security|192.0.2.10|ops|LAB-ID|login|success
15:01|security|203.0.113.75|nora|LAB-ID|login|failure
15:02|security|203.0.113.75|nora|LAB-ID|login|failure
15:03|security|203.0.113.75|nora|LAB-ID|login|failure
15:04|security|203.0.113.75|nora|LAB-ID|login|success
15:05|security|203.0.113.75|nora|LAB-ID|new_device|observed
15:06|network|192.0.2.10|ops|LAB-PROXY|request|allowed
15:07|security|198.51.100.18|lee|LAB-ID|login|failure
''', ('Find login failures in index=security and count by src.',{'index':'security','action':'login','result':'failure'},'src'),
 ('Select the full suspicious chain from the first repeated failure through new-device evidence.','2,3,4,5,6','Three failures, then success, then new-device context. This supports escalation, not certainty.'),
 q('Which next step is appropriate?','Escalate suspected account compromise for validation|Close because login succeeded|Run arbitrary commands against the source',0,'Successful access plus new-device evidence increases investigation priority.'),
 [q('How many failed logins from the unfamiliar source?','1|3|5',1,'E02–E04 are failures.'),q('Which result is outside the login aggregation but relevant?','E08|E01|E06',2,'The new-device event adds context after success.')],
 [('Show a search for failed login counts by source.','index=security action=login result=failure | stats count by src'),('What limits the certainty of your incident assessment?','The source is unfamiliar and a new device is observed, but owner validation and session activity are absent.')],
 'Produce a clear Splunk investigation report: query, grouped counts, chronology, impact hypothesis, next step.','Count burst → inspect raw login → new-device context → ticket')

add('QRadar lab: classify events, flows and log sources','QRadar AQL simulator',
'An artificial SIEM collection includes logs and network flows. Retrieve endpoint authentication events without substituting flows for logon outcomes.',
 'time kind logsource src dst username category outcome', '''
09:00|event|Windows-Security|192.0.2.5|198.51.100.10|lee|Authentication|failure
09:01|flow|NetFlow|192.0.2.5|198.51.100.10|none|Traffic|observed
09:02|event|Windows-Security|192.0.2.5|198.51.100.10|lee|Authentication|success
09:03|event|Proxy|192.0.2.8|198.51.100.80|alex|Web|allowed
09:04|flow|NetFlow|192.0.2.8|198.51.100.80|none|Traffic|observed
09:05|event|Linux-Auth|203.0.113.22|198.51.100.12|ops|Authentication|failure
''', ('Show records whose kind is event and logsource is Windows-Security.',{'kind':'event','logsource':'Windows-Security'},''),
 ('Select the Windows failure and success; exclude the associated flow.','1,3','The event records show outcomes; the flow records show traffic only.'),
 q('Which data source should you inspect to validate Windows authentication success?','Flow volume alone|Windows Security event log source|Only proxy logs',1,'The log source supplies actual authentication event outcomes.'),
 [q('What are flow records useful for?','Network communication context|Proving a password is correct by themselves|Reading every file',0,'Flows show communication metadata.'),q('Which record is network flow rather than a discrete logged event?','E01|E03|E02',2,'E02 has kind flow.')],
 [('What is a QRadar log source?','A configured source of event telemetry parsed and ingested by the SIEM.'),('How do events and flows differ?','Events represent discrete logged activities; flows summarize network communication.')],
 'Record the event-source evidence and keep traffic observations separate from authentication outcomes.','Log sources → events; network telemetry → flows')

add('QRadar lab: offense queue and prioritization','QRadar AQL simulator',
'A simulated offense queue contains a verified maintenance warning and two suspicious access offenses. Use the queue’s state and scope to prioritize.',
 'time kind offense username asset magnitude state category', '''
10:00|offense|O-201|system|LAB-WEB|3|open|Maintenance
10:02|offense|O-202|alex|LAB-ID|8|open|Authentication
10:04|offense|O-203|lee|LAB-WS|4|closed|Endpoint
10:06|offense|O-204|sam|LAB-FILE|6|open|Authentication
10:08|offense|O-205|ops|LAB-LNX|2|closed|Change
''', ('Find open authentication offenses.',{'state':'open','category':'Authentication'},''),
 ('Select the two authentication offenses that remain open.','2,4','Both are open authentication offenses; O-202 has higher stated magnitude.'),
 q('Which offense should you open first if policy prioritizes magnitude among open authentication offenses?','O-204, magnitude 6|O-201, maintenance|O-202, magnitude 8',2,'O-202 is the highest magnitude within the stated queue scope.'),
 [q('Is a high magnitude score proof of compromise?','No|Yes|It always means confirmed ransomware',0,'Magnitude prioritizes investigation; it is not proof.'),q('What should you open to understand the offense?','Delete source logs|Contributing events and flows|Ignore the source data',1,'Offense drilldown exposes supporting evidence.')],
 [('What is a QRadar offense?','A correlated grouping of relevant activity warranting investigation, prioritized using SIEM scoring.'),('How should L1 triage an offense?','Check scope, magnitude and state, inspect evidence, validate context, then escalate or close under policy.')],
 'Prioritize open offenses and justify the first case without equating magnitude with confirmed impact.','Offense queue → select open case → contributing records')

add('QRadar lab: AQL WHERE conditions','QRadar AQL simulator',
'A simulated Log Activity view includes authentication and web events with different outcomes. Construct an AQL query that isolates failed authentication events.',
 'time logsource src username category outcome', '''
11:00|Identity|203.0.113.4|alex|Authentication|failure
11:01|Proxy|203.0.113.4|alex|Web|blocked
11:02|Identity|203.0.113.4|alex|Authentication|failure
11:03|Identity|192.0.2.15|lee|Authentication|success
11:04|Windows|198.51.100.21|sam|Authentication|failure
11:05|Proxy|192.0.2.20|sam|Web|allowed
''', ('Use SELECT * FROM events with WHERE category=Authentication AND outcome=failure.',{'category':'Authentication','outcome':'failure'},''),
 ('Select the repeated failures against alex, not the proxy block or sam event.','1,3','Both are failed authentication records for the same source/account.'),
 q('Choose the proper AQL target for this event search.','SELECT * FROM events WHERE category = \'Authentication\' AND outcome = \'failure\'|DELETE FROM events|SELECT * FROM flows with no conditions',0,'The read-only query targets events with both constraints.'),
 [q('What does WHERE restrict?','The user interface theme|Rows meeting stated conditions|Network access permissions',1,'WHERE filters matching rows.'),q('How many matching authentication failures?','2|4|3',2,'E01, E03 and E05.')],
 [('What does AQL stand for in QRadar?','Ariel Query Language, used to search event and flow data.'),('How do you keep an authentication query precise?','Filter using relevant source/type/outcome, restrict time range, and verify returned fields.')],
 'List the query conditions, matching record count, repeated identity pattern and next investigation step.','Log Activity → AQL WHERE → failed authentication records')

add('QRadar lab: GROUP BY and source counts','QRadar AQL simulator',
'An analyst wants the number of failed authentications from each source to prioritize the most active address.',
 'time logsource src username outcome', '''
12:00|Identity|198.51.100.80|alex|failure
12:01|Identity|203.0.113.88|mia|failure
12:02|Identity|198.51.100.80|sam|failure
12:03|Identity|198.51.100.80|lee|failure
12:04|Identity|192.0.2.15|ops|success
12:05|Identity|203.0.113.88|mia|failure
12:06|Identity|198.51.100.80|alex|success
''', ('Use COUNT(*) grouped by src, restricted to outcome=failure.',{'outcome':'failure'},'src'),
 ('Mark all failures from the source with the highest failure count.','1,3,4','198.51.100.80 has three failures across three users.'),
 q('Choose the aggregation syntax for the local AQL subset.','SELECT * FROM events|SELECT src, COUNT(*) FROM events WHERE outcome = \'failure\' GROUP BY src|SELECT username FROM events',1,'COUNT(*) with GROUP BY src gives one count per source.'),
 [q('What is the top source failure count?','5|2|3',2,'Three failures match 198.51.100.80.'),q('Which field could reveal the broad account-targeting pattern?','username|time only|logsource only',0,'The distinct usernames provide cross-account context.')],
 [('Why use GROUP BY?','To aggregate the same field value and compute counts or other statistics.'),('What should you do after seeing a top source?','Drill into matching events, check usernames and timing, validate subsequent outcomes and investigate.')],
 'Document grouped counts and note that the most active source also has a success separate from the count.','Filter failures → GROUP BY src → drill back into individual rows')

add('QRadar lab: chronological search window','QRadar AQL simulator',
'An offense investigation needs a bounded window around the observed successful logon. The synthetic rows include distinct window tags for the exercise, not live Ariel time operands.',
 'time window username src host outcome', '''
08:58|before|nora|192.0.2.3|LAB-ID|success
09:01|incident|nora|203.0.113.16|LAB-ID|failure
09:02|incident|nora|203.0.113.16|LAB-ID|failure
09:03|incident|nora|203.0.113.16|LAB-ID|success
09:05|incident|lee|192.0.2.7|LAB-ID|success
09:11|after|nora|203.0.113.16|LAB-ID|logout
09:20|after|ops|192.0.2.4|LAB-ID|success
''', ('Filter the incident window for nora only. The local simulator uses a window field instead of real START/STOP time modifiers.',{'window':'incident','username':'nora'},''),
 ('Mark the three matching authentication events and the later logout that provides session context.','2,3,4,6','The incident window holds failures then success; a matching later logout is useful separate context.'),
 q('How should a real investigation scope its first search?','Search every record forever|Use only the ingest timestamp without checking event time|Start around the alert time, then expand if needed',2,'A bounded initial time range is useful; expand when context demands.'),
 [q('Which event shows the successful logon after failures?','E04|E02|E06',0,'E04 is success at 09:03.'),q('What should a timeline be sorted by?','Username alphabetically only|Normalized event time|Magnitude alone',1,'Event time reconstructs sequence, subject to clock uncertainty.')],
 [('How do you avoid missing relevant activity outside a window?','Start with a tight range, then deliberately expand before/after based on the evidence.'),('Why retain original timestamps?','They support reproducibility and help identify timezone/clock inconsistencies.')],
 'Write a short timeline and explain why the logout was excluded from the original search but considered separately.','Before → incident window → after')

add('QRadar lab: tune a noisy rule','Rule tuning simulator',
'A simulated rule fires on every failed login and floods the offense queue. Use this labeled training set to identify a more specific threshold and test maintenance exclusion.',
 'time src username group count outcome label', '''
13:00|192.0.2.12|lee|normal|1|failure|expected
13:01|192.0.2.13|ops|maintenance|6|failure|expected
13:02|203.0.113.50|alex|normal|8|failure|suspicious
13:03|192.0.2.14|sam|normal|2|failure|expected
13:04|198.51.100.25|mia|normal|7|failure|suspicious
13:05|192.0.2.13|ops|maintenance|1|success|expected
''', ('Select all failed groups labeled suspicious for evaluating this fictional rule.',{'outcome':'failure','label':'suspicious'},''),
 ('Mark the known maintenance noise record and the two suspicious high-volume groups.','2,3,5','The sample demonstrates maintenance-related noise and two high-volume nonmaintenance groups.'),
 q('Choose the simulated rule setting that catches both labeled suspicious groups, excludes this approved maintenance group and suppresses low-volume failures.','Trigger on every failure|Trigger at ≥7 failures per observed group; validated maintenance exclusions must be scoped|Disable the entire login alert',1,'The two suspicious groups are 7 and 8; test thresholds against broader real data before changes.'),
 [q('What would E02 be under a threshold ≥5 without context?','False positive in this labeled dataset|True negative|Proven unauthorized access',0,'The six maintenance failures are labeled expected.'),q('Why validate before rule deployment?','Rules never miss attacks|Changing rules is always safe|Tuning can introduce false negatives or suppress legitimate findings',2,'Use representative labeled examples and review the impact.')],
 [('Define false positive and false negative.','False positive: benign activity alerted; false negative: malicious activity missed.'),('What would you track after tuning?','Alert volumes, precision/recall estimates, missed incidents, exclusions and review dates.')],
 'Record the candidate threshold, excluded maintenance context, expected matches and limitations.','Original noisy rule → labeled validation set → proposed rule')

add('Week 4 practical: QRadar offense investigation','QRadar AQL simulator',
'Open offense Q28 in a synthetic queue. Its evidence includes login attempts, traffic and a sensitive action after success. Separate unrelated records.',
 'time offense source username host src category outcome', '''
14:00|Q28|Identity|nora|LAB-ID|203.0.113.66|Authentication|failure
14:01|Q28|Identity|nora|LAB-ID|203.0.113.66|Authentication|failure
14:02|Q28|Identity|nora|LAB-ID|203.0.113.66|Authentication|success
14:03|Q28|NetFlow|nora|LAB-FILE|203.0.113.66|Traffic|observed
14:04|Q28|FileAudit|nora|LAB-FILE|203.0.113.66|SensitiveRead|allowed
14:05|Q29|Identity|ops|LAB-ID|192.0.2.7|Authentication|success
14:06|Q30|Proxy|lee|LAB-PROXY|192.0.2.8|Web|blocked
''', ('Filter offense Q28 and count matching records by source.',{'offense':'Q28'},'source'),
 ('Mark failures, successful login and allowed sensitive read. Exclude the flow from these four principal evidence anchors.','1,2,3,5','The sequence combines authentication and resource-access evidence; the flow is supplementary context.'),
 q('Which priority is justified?','Escalate for urgent investigation of authenticated sensitive access|Close because only two failures occurred|Declare confirmed data exfiltration',0,'Sensitive reads after a suspicious login warrant timely escalation, but export/exfiltration is not shown.'),
 [q('Which source confirms the sensitive resource action?','Identity|FileAudit|NetFlow',1,'FileAudit documents the allowed read.'),q('What does the flow provide?','Proven contents|Owner consent|Observed communication context',2,'Flow metadata is not the payload.')],
 [('How do you investigate an offense across sources?','Inspect grouped event and flow details, recreate a timeline, validate identity and target resource actions.'),('How do you distinguish read versus exfiltration?','A read audit event proves access only; additional transfer/activity evidence is needed for exfiltration.')],
 'Produce offense Q28’s escalation report with source counts, evidence timeline, impact, uncertainty and next action.','Offense Q28 → identity → network flow → file audit')

add('Threat intelligence: IOCs and behavior','Indicator matching desk',
'A fictional intel list contains a hash and a domain; behavioral telemetry describes process and login activity. Match the exact indicator while distinguishing it from an observed behavior.',
 'time source host type value outcome', '''
09:00|Intel|feed|domain|sync-alert.example|listed
09:01|DNS|LAB-WS01|domain|sync-alert.example|observed
09:02|Intel|feed|hash|TRAINING-HASH-A1|listed
09:03|EDR|LAB-WS01|hash|TRAINING-HASH-A1|blocked
09:04|EDR|LAB-WS02|behavior|unexpected_child|alert
09:05|Identity|LAB-ID|behavior|new_device_login|observed
09:06|DNS|LAB-WS03|domain|docs.example|observed
''', ('Retrieve all rows whose value matches the fictional hash indicator.',{'value':'TRAINING-HASH-A1'},''),
 ('Mark the listed domain and its matching DNS event, and the listed hash and its matching EDR event.','1,2,3,4','The two exact IOC pairs match; behavior-only records are different signals.'),
 q('How should a simulated enrichment rule represent the hash match?','Match any string containing TRAINING|Exact indicator value match; add source and timestamp context|Block all process starts',1,'Exact matching preserves specificity and provenance.'),
 [q('Which record is behavior-based instead of an exact IOC match?','E05|E01|E03',0,'An unexpected child process is behavioral evidence.'),q('Does a listed domain prove compromise of LAB-WS01?','Always|Only if a hash also exists|No, validate what actually occurred',2,'A DNS observation is not necessarily successful access or compromise.')],
 [('What is an IOC?','An observable item associated with suspicious or malicious activity, such as a hash, domain or IP.'),('What is an IOA?','An observed pattern of activity or behavior indicating a potential attack, rather than just a static matching artifact.')],
 'Record matching indicators, provenance and outcomes. State whether each shows an observation or blocked event.','Fictional intel → exact match + behavior context → enrichment')

add('MITRE ATT&CK: map valid-account behavior','Technique mapping desk',
'A synthetic identity incident suggests misuse of authenticated access. Review the evidence and choose a candidate MITRE technique only when supported by the events.',
 'time source user host action outcome context', '''
10:00|Identity|aya|LAB-ID|login|success|unfamiliar_device
10:01|Identity|aya|LAB-ID|mfa|passed|unexpected_user_prompt
10:03|FileAudit|aya|LAB-FILE|read|allowed|sensitive_share
10:05|EDR|ops|LAB-W04|patch|expected|approved_change
10:06|UserReport|aya|LAB-ID|confirmation|not_expected|user_denies_activity
10:08|Proxy|lee|LAB-PROXY|request|blocked|unrelated
''', ('Filter the affected account aya across sources.',{'user':'aya'},''),
 ('Mark successful authentication, MFA context, sensitive read and user denial.','1,2,3,5','Successful authenticated activity, resource access and denial by the account owner support a suspected valid-account misuse investigation.'),
 q('Which technique is the best provisional mapping for the observed authenticated access?','T1078 Valid Accounts|A confirmed destructive impact technique|No technique because no malware file',0,'T1078 is a plausible behavior mapping. The mapping alone does not determine the attack path or confirm compromise.'),
 [q('What strengthens the finding beyond an unfamiliar device?','Approved unrelated patch|User denies the activity|Different user proxy block',1,'Account owner denial is meaningful corroboration.'),q('How should you phrase the technique mapping?','Confirmed full intrusion lifecycle|Unknown passwords disclosed|Candidate T1078, supported by observed evidence',2,'Mappings should identify the behavior and uncertainty.')],
 [('What is MITRE ATT&CK used for?','A knowledge base for describing observed adversary behavior and organizing detection/response coverage.'),('Why map evidence rather than just an alert label?','A label may be wrong; the actual observations support or contradict a candidate mapping.')],
 'Record the candidate technique, evidence IDs and why the mapping is provisional.','Identity → MFA → sensitive share → user confirmation')

add('Endpoint triage: sanitized malware indicators','EDR case desk',
'Inspect a synthetic endpoint alert using process and file metadata. The hashes are fictional labels and there is no binary or executable content.',
 'time host source actor item action outcome', '''
11:00|LAB-WS08|EDR|mia|unknown-tool.exe|process_start|observed
11:01|LAB-WS08|EDR|mia|TRAINING-HASH-M1|file_reputation|listed
11:02|LAB-WS08|EDR|mia|unknown-tool.exe|process_stop|blocked
11:03|LAB-WS08|EDR|mia|TRAINING-HASH-M1|quarantine|success
11:04|LAB-WS08|FileAudit|mia|worknote.txt|open|allowed
11:05|LAB-WS09|EDR|lee|update.exe|process_start|expected
''', ('Retrieve all EDR records on LAB-WS08, not FileAudit or LAB-WS09.',{'host':'LAB-WS08','source':'EDR'},''),
 ('Select the suspicious launch, matching hash, process block and file quarantine.','1,2,3,4','The evidence indicates an observed launch and two separate endpoint enforcement actions.'),
 q('What is a safe next step?','Restore the quarantined file to inspect it manually|Disable EDR on all endpoints|Preserve EDR evidence and request scope validation by the response team',2,'Do not restore a suspicious file or disable protections.'),
 [q('Which record shows quarantine completed?','E04|E02|E05',0,'E04 reports quarantine success.'),q('Does quarantine success prove there was no earlier impact?','Yes|No; investigate prior activity and scope|Only for executable files',1,'Blocking and quarantine protect against subsequent activity; earlier impact must be assessed.')],
 [('Which endpoint artifacts are useful to L1?','EDR detection IDs, process tree, image metadata, hash, signer, account, host, timing and action result.'),('How would you handle a suspected sample?','Follow the approved evidence and malware-handling procedure; do not run or restore it on a normal machine.')],
 'Summarize observed launch, reputation, enforcement status, unknown prior activity and requested scope verification.','Process start → reputation → block → quarantine')

add('Web/WAF: identify suspicious request outcomes','Web log viewer',
'A synthetic WAF export contains sanitized event labels only; no payload or executable code is included. Compare blocked web signatures with normal requests.',
 'time src path signature status action host', '''
12:00|192.0.2.10|/home|none|200|allow|LAB-WEB
12:01|203.0.113.30|/search|xss_like|403|block|LAB-WEB
12:02|203.0.113.30|/search|xss_like|403|block|LAB-WEB
12:03|198.51.100.90|/login|sqli_like|403|block|LAB-WEB
12:04|192.0.2.12|/help|none|200|allow|LAB-WEB
12:05|192.0.2.13|/api|none|500|allow|LAB-WEB
''', ('Filter the WAF blocks by signature and show only xss_like matches.',{'signature':'xss_like','action':'block'},''),
 ('Select all three suspicious WAF blocks, both categories.','2,3,4','Two xss_like and one sqli_like alerts were blocked. The 500 response is a separate troubleshooting event.'),
 q('Choose the correct investigation posture.','Confirm successful exploitation because signature matched|Preserve blocked request metadata and check application logs for corroborating impact|Disable the WAF',1,'Signature match and block result warrant validation without a claim of exploitation.'),
 [q('What does HTTP 403 indicate in this specific WAF export?','A blocked/forbidden request|A successful server exploit|Always a DNS issue',0,'The status and action together show the block.'),q('Which record has an application error but no signature?','E02|E04|E06',2,'The /api request has 500 and no signature.')],
 [('What is a WAF used for?','It can inspect web traffic and apply detection or blocking rules for unwanted request patterns.'),('How would you investigate a suspected web exploit safely?','Review sanitized request metadata, application/server logs, response status and affected assets in an authorized environment.')],
 'Describe the two web signature categories and enforcement outcomes, and separate the 500 error from the suspicious chain.','Client request → WAF → application outcome')

add('AD and cloud identity: MFA risk signals','Identity audit desk',
'A synthetic identity log records several authentication factors and an account change. Find the user who denied repeated MFA prompts before an unexpected successful sign-in.',
 'time user source src event outcome context', '''
13:00|maya|CloudID|203.0.113.31|MFA_prompt|denied|unfamiliar
13:01|maya|CloudID|203.0.113.31|MFA_prompt|denied|unfamiliar
13:02|maya|CloudID|203.0.113.31|MFA_prompt|approved|unfamiliar
13:03|maya|CloudID|203.0.113.31|sign_in|success|unfamiliar
13:04|maya|Directory|203.0.113.31|group_change|allowed|unplanned
13:05|ops|CloudID|192.0.2.15|MFA_prompt|approved|expected
13:06|ops|Directory|192.0.2.15|group_change|allowed|approved_change
''', ('Find all maya’s MFA prompt records.',{'user':'maya','event':'MFA_prompt'},''),
 ('Mark the two denials, later approval, successful login and unplanned change.','1,2,3,4,5','Repeated denials and eventual approval, followed by success and an unplanned directory change, warrant timely validation.'),
 q('What should L1 request now?','Validate owner activity and escalate the unplanned access/change to authorized responders|Assume approval proves consent|Change every directory group without approval',0,'Verify the account owner’s activity and request authorized containment if needed.'),
 [q('What is the direct evidence of change?','E01|E05|E06',1,'E05 records maya’s unplanned group change.'),q('Can an MFA approval be treated as proof of legitimate identity use?','Always|Only in cloud|No, consider user confirmation and context',2,'Approvals can be accidental or coerced; context matters.')],
 [('Why review MFA event patterns?','Repeated denials, approvals, unfamiliar devices and subsequent access can indicate unusual account use.'),('Which directory changes deserve review?','Unexpected group memberships, role changes, new credentials, policy modifications or account changes, contextualized by approved work.')],
 'Document the chronology, user and source, group change evidence and need for account-owner validation.','MFA denial → approval → sign-in → directory change')

add('Vulnerability triage: prioritize risk','Vulnerability workbench',
'A synthetic asset inventory has example CVSS scores and business context. Do not scan or exploit anything. Use exposure and criticality to recommend remediation priority.',
 'time asset finding score exposure criticality status', '''
14:00|LAB-WEB|TRAIN-VULN-A|9.8|external|high|open
14:01|LAB-DEV|TRAIN-VULN-B|9.8|isolated|low|open
14:02|LAB-ID|TRAIN-VULN-C|8.1|internal|high|open
14:03|LAB-TEST|TRAIN-VULN-D|5.3|isolated|low|open
14:04|LAB-WEB|TRAIN-VULN-E|7.5|external|high|fixed
14:05|LAB-FILE|TRAIN-VULN-F|6.5|internal|medium|open
''', ('Find open findings on externally exposed assets.',{'status':'open','exposure':'external'},''),
 ('Select both critical-score findings (9.8) so their different exposure/criticality can be compared.','1,2','The same score occurs on an externally exposed high-criticality asset and an isolated low-criticality asset.'),
 q('Which finding should be prioritized first under the stated exposure and criticality facts?','TRAIN-VULN-D|TRAIN-VULN-A|TRAIN-VULN-E, already fixed',1,'The external high-criticality asset with high score has the clearest priority here.'),
 [q('Why not use CVSS alone to rank work?','Asset exposure and business impact also matter|CVSS indicates password length|CVSS is a logon event ID',0,'CVSS expresses vulnerability severity, not all operational risk.'),q('What should an analyst do with a claim of remediation?','Assume vulnerable forever|Delete asset|Validate it using approved evidence and process',2,'Confirm remediation before marking it closed.')],
 [('What is the difference between CVSS and organizational risk?','CVSS rates technical severity; risk also includes exploitability context, exposure, business impact and controls.'),('What evidence supports patch closure?','Approved patch/change record plus appropriate authorized verification of affected versions or findings.')],
 'Give a ranked recommendation for the first three open findings and explain asset exposure/criticality.','Findings → score + exposure + criticality → prioritized remediation')

add('Incident response: choose the next phase','Response checklist',
'A synthetic case has confirmed suspicious account activity, a response team has contained the session and recovery remains pending. Practice selecting appropriate next actions without touching any real system.',
 'time caseid phase actor action result', '''
15:00|IR-35|Detection|L1|alert_validate|confirmed
15:05|IR-35|Analysis|L2|scope_assess|complete
15:10|IR-35|Containment|Responder|session_revoke|complete
15:20|IR-35|Eradication|Responder|unapproved_access_remove|complete
15:35|IR-35|Recovery|Owner|service_validate|pending
15:40|IR-35|Lessons|Lead|review|pending
''', ('Identify all pending response activities.',{'result':'pending'},''),
 ('Select containment and eradication completion and pending recovery; use the three anchors for the handoff.','3,4,5','Containment and eradication actions completed; recovery validation is not yet complete.'),
 q('Which simulated action should be next?','Close the incident immediately|Restore access without validation|Coordinate authorized service/account validation and monitoring during recovery',2,'Recovery validates restored operation and monitors for recurrence.'),
 [q('What is the purpose of containment?','Limit spread or harm|Delete all evidence|Immediately guarantee final recovery',0,'Containment limits current impact.'),q('What should happen before lessons learned?','Skip recovery|Validate recovery and record outcomes|Never record findings',1,'Post-incident review benefits from accurate response and outcome records.')],
 [('Contrast containment and eradication.','Containment limits harm; eradication removes the identified cause or unauthorized foothold.'),('Why is recovery validation important?','It confirms the service is safe and functioning, with appropriate monitoring and documented ownership.')],
 'Write a phase-by-phase handoff noting what is complete, pending, owners, and no unapproved changes.','Detection → Analysis → Containment → Eradication → Recovery → Review')

add('Evidence notes and reproducible handoff','Evidence notebook',
'A simulated ticket contains records with provenance and verification status. Identify which evidence can be cited as verified observations versus unverified claims.',
 'time item source owner status detail', '''
09:00|EVID-01|IdentityExport|analyst|verified|Login metadata exported; record ID available
09:02|EVID-02|Screenshot|analyst|verified|Proxy block shown; captured time recorded
09:04|EVID-03|ChatRumor|unknown|unverified|Someone claims data leaked
09:05|EVID-04|FileAudit|analyst|verified|Read event observed; transfer not shown
09:07|EVID-05|ResponderNote|responder|unverified|Containment planned, not confirmed
''', ('Find verified evidence items only.',{'status':'verified'},''),
 ('Select the verified file-read record and the two claims requiring validation.','3,4,5','EVID-04 supports a read; the leak claim and planned containment are unverified.'),
 q('Choose the correct evidence note wording.','File read observed; transfer and containment are unverified|Data definitely leaked and containment done|Delete notes after handoff',0,'Separating fact from inference makes a ticket defensible.'),
 [q('What is necessary for reproducibility?','Only a severity label|Source, record ID, time, query and handling notes|No identifiers',1,'These details help another analyst locate and re-evaluate evidence.'),q('Which source is only a rumor here?','FileAudit|IdentityExport|ChatRumor',2,'The rumor is not verified evidence.')],
 [('How do you keep a defensible evidence log?','Record source, time/timezone, identifiers, collection method, handling and observed facts separately from inference.'),('What should a handoff say about planned but unconfirmed actions?','Clearly mark them as planned or pending, not completed.')],
 'Draft an evidence note distinguishing facts, claims, provenance and a validation request.','Source record → verified evidence → ticket with confidence')

add('Case lab: phishing to authenticated access','Multi-source timeline',
'An employee reported a payroll-themed message. Correlate a fictional message, proxy activity and identity evidence; no links, attachments or personal content are included.',
 'time source user ref event outcome', '''
10:00|Email|zoe|P37|suspect_message|delivered
10:02|Proxy|zoe|P37|request|allowed
10:03|Identity|zoe|P37|login|failure
10:04|Identity|zoe|P37|login|success
10:05|Identity|zoe|P37|new_device|observed
10:07|UserReport|zoe|P37|activity_confirmation|not_expected
10:08|Email|lee|P38|newsletter|delivered
''', ('Collect all P37 records and count by source.',{'ref':'P37'},'source'),
 ('Select the delivery, allowed request, login failure and success, new device and user denial as the full sequence.','1,2,3,4,5,6','The chain shows multiple concerning observations, including user denial. Credential capture itself is not observed.'),
 q('What response should L1 request?','Delete all email without preserving evidence|Escalate for authorized account/endpoint containment and message scope review|Assume no risk because login succeeded',1,'The correlated chain and account-owner denial warrant urgent authorized response.'),
 [q('Does the proxy allow prove credential entry?','No|Yes|Only for payroll messages',0,'A web request does not establish form submission or password theft.'),q('Which record provides the owner’s confirmation?','E04|E02|E06',2,'E06 states the activity was not expected.')],
 [('What do you look for after a phishing report?','Message metadata, whether the request was accessed, identity/MFA events, endpoint signals and user confirmation.'),('How do you communicate a likely account compromise?','Describe the observed chain and uncertainty, prioritize validation and authorized response, and avoid claiming unobserved credential theft.')],
 'Write a concise incident report with chronology, data sources, user statement, unknown credential capture and next step.','Message → web request → identity events → owner denial')

add('Case lab: network anomaly and transfer','Network investigation',
'A simulated network export includes approved backups and a new outbound connection. Volume and destination metadata are available, but file contents are not.',
 'time host dst plan bytes_kb action context', '''
11:00|LAB-FILE|198.51.100.10|backup|50000|allowed|approved
11:02|LAB-FILE|198.51.100.10|backup|48000|allowed|approved
11:05|LAB-WS09|203.0.113.99|unknown|82000|allowed|unfamiliar_destination
11:06|LAB-WS09|203.0.113.99|unknown|86000|allowed|unfamiliar_destination
11:07|LAB-WS09|203.0.113.99|unknown|0|blocked|policy_update
11:08|LAB-WS10|198.51.100.20|browser|500|allowed|expected
''', ('Filter traffic from LAB-WS09 to the unfamiliar destination; include all outcomes.',{'host':'LAB-WS09','dst':'203.0.113.99'},''),
 ('Mark the two allowed transfers and the later block to the new destination.','3,4,5','The records indicate substantial allowed traffic then a block, not proof of which contents were transferred.'),
 q('Which next step fits this evidence?','Report confirmed theft of private data|Allow all unknown destinations|Check approved application/owner context and data-access records; escalate possible unusual transfer',2,'Volume and unfamiliar destination justify investigation, but content/authorization must be validated.'),
 [q('How much allowed traffic went to the unfamiliar destination in this sample?','168000 KB|82000 KB|0 KB',0,'82000 + 86000 = 168000 KB.'),q('Why distinguish backup traffic?','All backups are malicious|Approved large-volume jobs can be expected|Bytes alone show passwords',1,'Context matters for anomaly triage.')],
 [('How can flows support an exfiltration investigation?','They provide timing, endpoints, direction and volumes; correlate with file/user/application evidence.'),('Why not rely solely on volume?','Legitimate backups and updates can be large; the behavior and context determine significance.')],
 'State observed transfer volume, destination, allow/block results, plausible risk and records needed to establish content or authorization.','Approved backup baseline vs unfamiliar outbound destination')

add('Case lab: endpoint persistence alert','EDR case desk',
'A fictional endpoint report describes an unexpected startup configuration entry. The exercise contains names and event labels only; it does not install or modify startup entries.',
 'time host source item event outcome context', '''
12:00|LAB-WS10|EDR|helper.exe|process_start|observed|unknown
12:01|LAB-WS10|ConfigAudit|ExampleStartup|entry_created|allowed|unapproved
12:02|LAB-WS10|EDR|helper.exe|process_stop|blocked|policy
12:03|LAB-WS10|ConfigAudit|ExampleStartup|entry_review|pending|unapproved
12:04|LAB-WS11|ConfigAudit|ApprovedUpdater|entry_created|allowed|change_ticket
12:06|LAB-WS11|EDR|updater.exe|process_start|expected|trusted
''', ('Find configuration audit records for ExampleStartup.',{'source':'ConfigAudit','item':'ExampleStartup'},''),
 ('Select the unknown process event, unapproved entry creation, block and pending review.','1,2,3,4','The endpoint block is distinct from the persistent configuration item, whose review remains pending.'),
 q('What should be requested next?','Assume the blocked process removed all persistence|Escalate for authorized configuration validation and remediation|Create a new startup entry to reproduce it on production',1,'Process enforcement does not prove the independent startup entry was removed.'),
 [q('What distinguishes LAB-WS11’s entry?','Approved change ticket|An identical unapproved context|No recorded event',0,'The second entry is an approved comparator.'),q('Which state remains unresolved?','Process startup was never observed|All configuration removed|ExampleStartup entry review pending',2,'E04 explicitly reports the pending review.')],
 [('Why review persistence-related logs?','Unexpected changes enabling repeated execution merit validation, especially with suspicious process activity.'),('How do you avoid disrupting legitimate startup configuration?','Compare approved changes, preserve evidence and let authorized responders perform scoped remediation.')],
 'Document the process/config sequence, approved comparator, pending action and requested validation.','Unknown process → startup entry event → process block + pending entry review')

add('Python for SOC: CSV grouping logic','CSV workbench',
'A small synthetic login export is available. Practice the actual data-filter and count operation in the browser. It is a simulation of the logic, not a Python interpreter.',
 'time username src outcome', '''
13:00|ana|192.0.2.7|success
13:01|alex|203.0.113.51|failure
13:02|alex|203.0.113.51|failure
13:03|lee|198.51.100.44|failure
13:04|alex|203.0.113.51|failure
13:05|lee|198.51.100.44|success
13:06|sam|192.0.2.8|failure
''', ('Filter failure rows and group by username to reproduce the Counter-style result.',{'outcome':'failure'},'username'),
 ('Select the records counted under alex; verify the resulting count against raw rows.','2,3,5','Three alex rows have outcome failure; the dictionary count should be 3.'),
 q('Choose the correct Python-style counting logic for each CSV row.','if outcome == success: count all users|Overwrite each username counter with 0|if row["outcome"] == "failure": counts[row["username"]] += 1 (initialized default 0)',2,'Filter first, then increment the username’s initialized counter.'),
 [q('Which data structure is convenient for username-to-count mapping?','Dictionary / Counter|A single string only|A router',0,'A dictionary maps keys to counts.'),q('What output should alex have?','1|3|4',1,'Three failure records match alex.')],
 [('How would you load a CSV safely in Python?','Use csv.DictReader on a known local synthetic file; validate required column names and handle unexpected rows.'),('How do you check a counting script?','Test against a small hand-counted dataset, empty input, duplicate semantics and invalid fields.')],
 'Write the failure counts by user and a brief Python pseudocode algorithm. Do not modify any live SOC data.','CSV rows → filter outcome → group username → counts')

add('Simulated shift: prioritize five alerts','Alert queue',
'You are the L1 analyst in a five-alert mock shift. Triage by observed impact, confidence and owner context rather than alert label alone.',
 'time alert asset event outcome priority context', '''
14:00|A-1|LAB-ID|unexpected_login|success|high|user_denied
14:01|A-2|LAB-WEB|waf_signature|blocked|medium|no_impact_seen
14:02|A-3|LAB-DEV|update_alert|expected|low|approved_change
14:03|A-4|LAB-FILE|service_outage|down|high|business_impact
14:04|A-5|LAB-WS|unknown_process|blocked|medium|scope_unknown
''', ('Filter high-priority alerts in this simulated queue.',{'priority':'high'},''),
 ('Select both alerts requiring immediate attention and identify the different impact types in your ticket.','1,4','Unauthorized-account suspicion and an active outage are both high priority under the given policy.'),
 q('How would you manage these two high-priority alerts?','Work A-1 and coordinate outage ownership for A-4 immediately, per policy|Close all blocked alerts without review|Treat approved maintenance as highest priority',0,'Compromise suspicion and confirmed outage require timely routing; lower priority cases still need triage.'),
 [q('Which case has direct availability impact?','A-2|A-4|A-5',1,'The file service is down with business impact.'),q('Which case has an explicitly approved change?','A-1|A-4|A-3',2,'A-3 is expected maintenance.')],
 [('How do you handle multiple alerts at once?','Prioritize impact and risk, route urgent cases to the right owners, document status and track the rest.'),('How do you decide when to close a noisy alert?','Validate expected context, evidence and policy; document the reason and any follow-up.')],
 'Write a shift handoff with all five IDs, priority rationale, clear ownership/escalation and pending lower-priority review.','Five alerts → high-priority routing → queue handoff')

add('Capstone: suspicious login to sensitive access','Multi-source incident desk',
'A mock incident spans a mail gateway, identity platform, endpoint and file audit. Produce a coherent timeline and assess impact without claiming evidence you do not have.',
 'time caseid source user host action outcome', '''
15:00|CAP42|Email|ravi|LAB-MAIL|message|delivered
15:02|CAP42|Proxy|ravi|LAB-WS|request|allowed
15:03|CAP42|Identity|ravi|LAB-ID|MFA_prompt|denied
15:04|CAP42|Identity|ravi|LAB-ID|login|success
15:05|CAP42|EDR|ravi|LAB-WS|child_process|blocked
15:07|CAP42|FileAudit|ravi|LAB-FILE|sensitive_read|allowed
15:08|CAP42|UserReport|ravi|LAB-ID|confirmation|not_expected
15:09|CAP99|Change|ops|LAB-FILE|backup|expected
15:12|CAP42|Response|responder|LAB-ID|session_revoke|complete
''', ('Filter CAP42 events and group by source.',{'caseid':'CAP42'},'source'),
 ('Mark the MFA denial, successful login, sensitive read, user denial and completed session revoke: key identity/impact/response anchors.','3,4,6,7,9','The evidence supports suspected unauthorized access with a sensitive read; a session revocation is recorded as complete.'),
 q('Which incident status best fits?','Confirmed complete data exfiltration|Suspected account misuse with sensitive access; containment action recorded, scope/recovery pending|Benign because a process was blocked',1,'The observed read and owner denial are concerning, but transfer, root cause and recovery are not established.'),
 [q('What action is explicitly complete?','Session revoke|Full eradication|Data recovery',0,'E09 records completed session revocation.'),q('What event indicates access to sensitive data?','E02|E05|E06',2,'FileAudit shows sensitive read, not an export.')],
 [('Give a two-minute case summary.','Describe message, web request, MFA denial, login, endpoint block, read, user denial and completed containment; identify unknowns.'),('What should be validated before incident closure?','Affected identities/assets and data scope, unauthorized changes, containment completeness, recovery and documentation.')],
 'Produce a portfolio-ready simulated incident report including evidence references, timeline, impact limits, actions taken and pending validation.','Email → proxy → identity → endpoint/file audit → response')

add('Mock interview: explain an investigation','Interview case desk',
'You have a short simulated interview case. The interviewer expects an evidence-led explanation, not rote definitions. Build a query and defend the prioritization.',
 'time user src host event result', '''
09:00|sita|192.0.2.10|LAB-ID|login|success
09:01|john|203.0.113.55|LAB-ID|login|failure
09:02|john|203.0.113.55|LAB-ID|login|failure
09:03|john|203.0.113.55|LAB-ID|login|success
09:04|john|203.0.113.55|LAB-ID|new_device|observed
09:05|ops|192.0.2.11|LAB-ID|change|expected
''', ('Find all john’s records; retain successes and new-device evidence.',{'user':'john'},''),
 ('Mark the two failures, later success, and new-device observation.','2,3,4,5','This is the complete relevant chronology of the simulated case.'),
 q('What should you tell the interviewer?','The user is certainly hacked|All successful logins are safe|The pattern is suspicious; owner/activity validation and escalation are appropriate',2,'A defensible analyst states evidence, uncertainty and next action.'),
 [q('What additional data would improve confidence?','MFA, user confirmation and session/activity logs|The user’s private passwords|A screenshot of unrelated messages',0,'Relevant context validates legitimacy and scope.'),q('What does the new-device event add?','Proof of ransomware|Risk context corroborating the sign-in pattern|No information',1,'It strengthens suspicion but requires validation.')],
 [('Walk the interviewer through triage.','Check source/user/time, failure count and subsequent success, new-device context, assess impact, verify owner activity and escalate with evidence.'),('Explain the limits of your conclusion.','The evidence shows a suspicious pattern, not proven compromise or data loss. Further validation is needed.')],
 'Write a 60-second interview-style investigation summary: what happened, what you checked, result, next action.','Evidence → reasoning → interview explanation')

add('Combined SPL/AQL scenario: same investigation','Dual SIEM simulator',
'You receive an identical synthetic event dataset in two simulated SIEM dialects. Find authentication failures by source and verify that both readable queries produce the same counts.',
 'time index src username category outcome', '''
10:00|security|203.0.113.29|alex|Authentication|failure
10:01|security|203.0.113.29|alex|Authentication|failure
10:02|security|203.0.113.29|mia|Authentication|failure
10:03|security|198.51.100.15|lee|Authentication|failure
10:04|network|203.0.113.29|alex|Web|blocked
10:05|security|203.0.113.29|alex|Authentication|success
10:06|security|192.0.2.3|ops|Authentication|success
''', ('In both SPL and AQL, filter Authentication failures and group by src. The simulator accepts both dialects; complete both searches.',{'category':'Authentication','outcome':'failure'},'src'),
 ('Select the three failures from the top source and the later successful authentication separately for the handoff.','1,2,3,6','Three failures from the top source and a subsequent success are central; the Web block is a different category.'),
 q('Which pair represents equivalent logic?','SPL: category=Authentication outcome=failure; AQL: SELECT * FROM events (no filter)|SPL: category=Authentication outcome=failure then stats count by src; AQL: SELECT src, COUNT(*) FROM events WHERE category=Authentication AND outcome=failure GROUP BY src|SPL: all events; AQL: delete failed events',1,'Both expressions filter the same categories/outcomes and group counts by source.'),
 [q('What top-source failure count should match between tools?','3|4|5',0,'There are three relevant failed authentication records from 203.0.113.29.'),q('What should you check if real tools disagree?','Delete one index|Trust whichever count is larger|Time window, source ingestion, field normalization, filtering and duplicates',2,'Equivalent logic depends on equivalent data and extraction.')],
 [('Write equivalent SPL and AQL searches.','SPL: category=Authentication outcome=failure | stats count by src. AQL: SELECT src, COUNT(*) FROM events WHERE category=\'Authentication\' AND outcome=\'failure\' GROUP BY src.'),('Why might counts differ across SIEMs?','Different data sources, time boundaries, field mappings, deduplication or query semantics.')],
 'Record both query results, top source, observed success and how you would investigate a discrepancy.','Same synthetic events → SPL grouping ⇄ AQL grouping')

add('Final independent incident and portfolio review','Final assessment case',
'You are on a simulated L1 shift with a fresh mixed dataset. Build the query, reconstruct the incident, choose the next action and write a complete portfolio ticket without looking at interview answers first.',
 'time caseid source user host src action outcome', '''
11:00|FINAL-A|Identity|priya|LAB-ID|203.0.113.72|login|failure
11:01|FINAL-A|Identity|priya|LAB-ID|203.0.113.72|login|failure
11:03|FINAL-A|Identity|priya|LAB-ID|203.0.113.72|login|success
11:04|FINAL-A|MFA|priya|LAB-ID|203.0.113.72|factor_change|allowed
11:05|FINAL-B|Firewall|none|LAB-FW|198.51.100.53|connect|blocked
11:06|FINAL-A|FileAudit|priya|LAB-FILE|203.0.113.72|sensitive_read|allowed
11:07|FINAL-A|UserReport|priya|LAB-ID|local|confirmation|not_expected
11:08|FINAL-C|Change|admin|LAB-DEV|local|approved_patch|expected
11:10|FINAL-A|Response|analyst|LAB-ID|local|containment_request|pending
''', ('Retrieve only FINAL-A records and group by source; reconstruct the case independently.',{'caseid':'FINAL-A'},'source'),
 ('Select the two login failures, success, factor change, sensitive read and owner denial (six evidence records).','1,2,3,4,6,7','The linked chain includes authenticated access, changed factor, sensitive read and user denial. The containment request remains pending.'),
 q('Which conclusion and next action fit best?','Suspected account compromise with sensitive access; urgent authorized containment/scope validation|Confirmed full data theft and complete response|Close all cases as benign maintenance',0,'The evidence warrants urgent escalation; neither data export nor containment completion is established.'),
 [q('Which record explicitly shows containment is not finished?','E05|E09|E08',1,'E09 is the pending request.'),q('Which separate case is explicitly expected?','FINAL-A|FINAL-B|FINAL-C',2,'FINAL-C is the approved patch.')],
 [('Deliver your incident briefing in two minutes.','Summarize two failures, success, factor change, sensitive read, owner denial; note pending containment and unknown export. Explain why blocked traffic/approved patch are unrelated.'),('What are your priorities as an entry-level analyst?','Preserve evidence, communicate accurately, escalate promptly within policy, validate scope and track pending response actions.')],
 'Submit a final portfolio report with severity, case title, time window, sources, exact timeline, observed impact vs inference, completed/pending actions and escalation request. Label it simulated.','Fresh alerts → independent investigation → portfolio report')

if __name__=='__main__':
    assert len(L)==45, len(L)
    for i,x in enumerate(L,1):
        assert x['day']==i and x['title'] and len(x['rows'])>=5
        assert all(len(r)==len(x['cols'])+1 for r in x['rows'])
    # Source is safe synthetic content. Real execute capability is intentionally absent.
    Path('curriculum.json').write_text(json.dumps(L,ensure_ascii=False,separators=(',',':')),encoding='utf-8')
    print('Validated',len(L),'lessons,',sum(len(x['rows']) for x in L),'records,',sum(len(x['quiz']) for x in L),'quizzes,',sum(len(x['interviews']) for x in L),'interviews')
