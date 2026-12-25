# CVE coverage

The CVEs yawast detects, grouped by product. Each detection is one of
three kinds:

- **Probe:** a check written for the CVE. It sends what the vulnerable
  release answers differently, and confirms what it can safely. A few
  read the version instead (marked *version*).
- **Weakness:** a rule for a class of weakness that a CVE is the
  well-known example of. The finding names the CVE: a TLS server offering
  export suites is FREAK, whatever its software.
- **Generic, validated:** a general check (injection, smuggling,
  deserialization, access control) that found the CVE in a lab running the
  vulnerable release. It finds the same flaw in software with no CVE.

[cisa-kev.md](cisa-kev.md) lists CISA's Known Exploited Vulnerabilities a web
scanner can reach, by platform and license, with each one's status here
(regenerate it with `go run ./scripts/cisakev` after changing this file).

The level is the lowest `--level` the detection runs at: `passive` reads
what the site sends anyway, `safe` (the default) sends harmless requests,
and `intrusive` and `dangerous` change things or can disrupt the target
([Levels](https://yawast.com/levels/)).

Not listed:

- **JavaScript libraries:** 436 CVEs in 80 libraries, matched by version
  from Retire.js's data (`internal/retire/jsrepository.json`), reported as
  `js.vulnerable.high`, `.medium`, and `.low`.
- **Outdated software:** `software.outdated` and `software.unsupported`
  compare a version against the current release and its end of life, not
  against CVEs.
- CVEs a lab ran that yawast didn't find, such as some of the WordPress
  plugins in `test/labs/wordpress-auth`, Django's CVE-2021-35042 (`test/labs/django-sqli`: it needs
  the model's table name, which nothing shows), Tornado's CVE-2023-28370
  (`test/labs/static-redirect`: it needs the server's own directory), and
  those whose labs couldn't show the flaw or its fix (Werkzeug's
  CVE-2020-28724, Bottle's CVE-2016-9964, Sequelize's CVE-2023-22578,
  systeminformation's CVE-2020-7752, Django's CVE-2023-36053, negotiator's
  CVE-2016-10539, mixin-deep's CVE-2019-10746, Django's CVE-2024-42005,
  path-to-regexp's CVE-2024-45296, Koa's CVE-2025-25200), Spring's CVE-2024-38819 (a symbolic
  link the scan can't know of, `test/labs/spring-routerfn`), Shiro's
  CVE-2022-32532 (its own invalid-request filter refuses the line break in
  a default setup), Redash's CVE-2021-41192 (before 10.0.0 it sets no
  session cookie before signing in, so its default secret can't be
  checked), Title Experiments Free's CVE-2022-0784 and WP Statistics'
  CVE-2022-0651, WPS Hide Login's CVE-2021-24917, Ultimate Member's
  CVE-2024-1071 (`test/labs/wordpress-sqli`), Undertow's CVE-2020-1757 (a
  JSP's security constraint held against every `;` form tried on WildFly
  19.1), the WordPress plugins tried and dropped in
  `test/labs/wordpress-plugins` (Easy Digital Downloads' CVE-2023-23489,
  HTML5 Video Player's CVE-2024-5522, 10Web Map Builder's CVE-2023-0037,
  MasterStudy LMS' CVE-2024-1512, KiviCare's CVE-2022-0786, RSVPMaker's
  CVE-2022-1768, TI WooCommerce Wishlist's CVE-2022-0412), elFinder's
  CVE-2021-32682 (proving it would overwrite one of the site's files),
  OneDev's CVE-2024-45309, Drupal's CVE-2026-132165 (the installer
  re-runs only when the database looks gone, which takes exhausting the
  server's connections), Livewire's CVE-2025-54068 (telling 3.6.3 from
  3.6.4 harmlessly would take building a hydration gadget), GeoServer's CVE-2026-120705 (the
  GetFeatureById ID injection reproduced on 2.28.5 and on 2.28.6, the
  fixed release, alike; an XInclude in it never resolved, so nothing told
  them apart), Pipeline:
  Groovy's CVE-2019-1003030 (`checkScriptCompile` ran no constructor or
  `@ASTTest` in `test/labs/jenkins-sandbox`: the `@Library` transform fails
  first), Ghostscript's CVE-2017-8291 (GhostButt: a
  memory corruption proof, which could crash the processor), Jenkins'
  CVE-2017-1000353 (a plain URLDNS object is deserialized by fixed releases
  too; telling them apart needs a SignedObject chain), Kibana's
  CVE-2020-7012 (it needs writes to the Kibana index), ColdFusion's CVE-2023-29300 (`test/labs/coldfusion`:
  neither a JNDI lookup nor the errors told Update 6 from 7), Jenkins'
  CVE-2018-1000861 (vulhub's image runs with security off, so there's no
  bypass to show), GoAhead's CVE-2021-42342 (the sample CGI shows no
  environment), Nexus Repository's CVE-2019-7238 (it needs a package
  uploaded first), Apache CXF's CVE-2024-28752 (`test/labs/apache-cxf`:
  vulhub's environment is CVE-2022-46364's JAXB flaw; built with the Aegis
  binding at 3.5.7, the service didn't fetch the include), GitLab's
  CVE-2026-97229 (showing it crashes a Puma worker), Kong's CVE-2020-11710 (the Admin API listens on localhost
  as the image ships), Traefik's CVE-2020-15129 (2.2.7 didn't use
  `X-Forwarded-Prefix` in its redirects), H2O-3's CVE-2023-6569 and
  CVE-2024-6854 (showing them writes files), AnythingLLM's CVE-2024-6842
  (no image of 1.5.5 is published), Flowise's
  CVE-2024-36420 (not tested: a file name that doesn't exist crashes the
  server), Ollama's CVE-2024-39722 and CVE-2024-37032 (`test/labs/ollama`), Rack's
  CVE-2020-8161 (`Rack::Directory` lists outside its root only through a
  directory whose name holds glob characters), Spring Cloud Config's
  CVE-2020-5405 and MLflow's CVE-2023-6909 and CVE-2024-1483
  (`test/labs/spring-cloud-config`, `test/labs/mlflow`), the request
  smuggling CVEs of back-end servers (Gunicorn's CVE-2024-1135, Puma's,
  Waitress's, Node.js's: showing them needs a front end that passes the
  malformed request on),
  and ComfyUI's CVE-2026-22777 (`test/labs/comfyui`: showing it means
  changing the configuration).
  The labs' READMEs say why.

- **KEV entries reviewed and not checked** (`dev-docs/cisa-kev.md`), to
  look at again:
  - *Windows only* (the labs run Linux containers): ManageEngine
    ADSelfService Plus's CVE-2021-40539 and CVE-2022-28810 and Desktop
    Central's CVE-2020-10189 and CVE-2021-44515, Srimax Output
    Messenger's CVE-2025-27920, Ajax.NET
    Professional's CVE-2021-23758, DotNetNuke's CVE-2017-9822,
    CVE-2018-15811 and CVE-2018-18325, Idunno AntiCsrf's CVE-2026-131914,
    Rejetto HFS 2's CVE-2014-6287 and CVE-2024-23692, PHP-CGI's
    CVE-2024-4577 (a Windows code page).
  - *Not over HTTP, or local*: CouchDB's CVE-2022-24706 (the Erlang
    distribution port), OMI's CVE-2021-38645, CVE-2021-38648 and
    CVE-2021-38649 (local privilege escalation; 1.6.8-1 fixes them with
    CVE-2021-38647, which `apps.omi` checks), Zammad's CVE-2026-102490
    (local root).
  - *Needs an account, or an administrator's*: ManageEngine's
    CVE-2022-47966 (only where SAML sign-in has been set up, which needs an
    identity provider configured; ServiceDesk Plus's archive has the
    builds), TIBCO JasperReports'
    CVE-2018-5430, FortiWeb's CVE-2025-58034,
    PaperCut's CVE-2023-2533
    (CSRF against a signed-in administrator), Plex's CVE-2020-5741
    (the owner's camera upload), JFrog Artifactory's
    CVE-2026-66384 (a Docker remote repository's cache path),
    LiteLLM's CVE-2026-40217
    (an admin's guardrail test), Drupal's CVE-2018-7602 and CVE-2020-13671,
    Fuel CMS's CVE-2020-17463, Gitea's CVE-2026-60004 (repository write),
    GitLab's CVE-2021-22175, Gogs's CVE-2025-8110, Langflow's
    CVE-2026-55255 (two accounts), MinIO's CVE-2023-28434, n8n's
    CVE-2025-68613, Pi-hole's CVE-2020-8816, rConfig's CVE-2020-10221,
    Roundcube's CVE-2017-16651, CVE-2021-44026 and CVE-2025-49113,
    Strapi's CVE-2023-22894, Wazuh's CVE-2025-24016, ScadaBR's
    CVE-2021-26828 and CVE-2021-26829 (behind its sign-in), Nexus
    Repository's CVE-2020-10199 (an expression in a signed-in user's
    repository request), Nagios XI's CVE-2019-15949, CVE-2021-25296,
    CVE-2021-25297 and CVE-2021-25298 (an administrator's pages, in a
    commercial product).
  - *The proof would do harm*: Adobe Commerce and Magento's CVE-2025-54236
    (SessionReaper writes a session file), CVE-2026-48356 (an upload),
    CVE-2026-75650 (code in template processing) and CVE-2026-71362 (a
    stored script); Magento shows no patch level to gate them on; denial of service (Struts 1's
    CVE-2006-1547, HTTP/2 Rapid Reset's CVE-2023-44487, .NET's
    CVE-2023-38180, Multi-Router Looking Glass's CVE-2014-3931, a buffer
    overflow), memory corruption (PHP's CVE-2026-109618), deleting files
    (ImageMagick's CVE-2016-3715), a race (WordPress's CVE-2026-119977),
    taking over accounts or settings (GitLab's CVE-2023-7028, which mails a
    reset to another address; October CMS's CVE-2021-32648; ProjectSend's
    CVE-2024-11680; phpMyAdmin's CVE-2009-1151, which writes its config;
    Roundcube's CVE-2020-12641, a command in a setting only its installer
    writes),
    a file named after a command (bash's CVE-2014-7169: the parse error
    redirects the next command's output), exhausting the server
    (Drupal's CVE-2026-136716, chained with CVE-2026-132165).
  - *A whole platform to stand up*: CyberPanel's CVE-2024-51378 and
    CVE-2024-51567, EyesOfNetwork's CVE-2020-8655 and CVE-2020-8657,
    FreePBX's CVE-2019-19006, CVE-2025-57819 and CVE-2025-64328, Apache
    Kylin's CVE-2020-1956 (Hadoop), Argo CD's CVE-2024-37152 (Kubernetes),
    dotCMS's CVE-2022-26352, ONLYOFFICE's CVE-2021-3199 and
    CVE-2026-142119, Collabora's built-in CODE server for Nextcloud
    (CVE-2026-110447), WSO2's CVE-2026-5430, Xen Orchestra's
    CVE-2026-133469 (its images are tagged by component, not release),
    Apache Roller's CVE-2026-129448 (its lab didn't set up), Zammad's
    CVE-2026-102489, PlaySMS's CVE-2020-8644 (a source install with its
    database and installer; its login form's template injection may suit
    `inject.ssti`), TYPO3's CVE-2026-125160 (a form with an upload
    element, set up in a site), Pentaho Business Analytics' CVE-2022-43769 and
    CVE-2022-43939.
  - *An application to build around a library*: Adobe BlazeDS's
    CVE-2009-3960, ADOdb's CVE-2025-46337,
    Apache Axis 1's CVE-2026-90436 (no fixed release either), PrimeFaces'
    CVE-2017-1000486, RichFaces' CVE-2018-14667, Seam 2's CVE-2010-1871,
    ZK's CVE-2022-36537, Log4j's CVE-2021-45046 (a context lookup in a
    non-default pattern), Laravel's CVE-2018-15133 (an APP_KEY anyone
    knows, which `http.laravel.known-key` reports, is the precondition).
  - *Needs a license to set up*: Confluence's
    CVE-2022-26138 (the Questions for Confluence app's account, an app to
    install) and CVE-2019-3398 (a signed-in user's attachment), vBulletin's CVE-2019-16759
    and CVE-2020-17496 (sold, not downloadable).
  - *ColdFusion, not reproduced*: CVE-2024-20767 (on 2021 Update 12, the
    server manager's getHeartBeat answered 500 with no UUID for the PMS
    servlet), and the releases Adobe's images don't cover (CVE-2013-0625,
    CVE-2013-0629, CVE-2013-0631, CVE-2013-0632 for ColdFusion 9 and 10;
    CVE-2017-3066, CVE-2018-4939 and CVE-2018-15961 for 11 to 2018),
    CVE-2026-48282 (in RDS, off in Adobe's images, whose only 2023
    releases are past the fix), CVE-2023-29298 and CVE-2023-38205 (bypasses
    of an administrator lockdown the images don't configure), CVE-2023-26359
    and CVE-2023-38203 (WDDX deserialization, which like CVE-2023-29300
    showed nothing to tell releases apart without a gadget).
  - *Zimbra Collaboration*, tried with Zimbra's own preconfigured images
    (zimbra/zcs-dev, 8.8.3 to 8.8.12; LDAP's StartTLS has to be turned
    off, as the image's certificates expired): CVE-2019-9670 affects 8.7.x
    only (8.8.9 rejects a DOCTYPE outright); CVE-2019-9621 needs a user's
    auth token; the cross-site scripting entries (CVE-2018-6882,
    CVE-2022-24682, CVE-2022-27926, CVE-2023-34192, CVE-2023-37580,
    CVE-2024-27443, CVE-2025-27915, CVE-2025-48700, CVE-2025-66376) need a
    mailbox and a victim; CVE-2022-27925, CVE-2022-41352 and CVE-2022-37042
    upload files; CVE-2022-27924 poisons memcached with credentials;
    CVE-2024-45519 runs commands through SMTP journaling; CVE-2020-7796
    needs the WebEx zimlet; CVE-2025-68645 and CVE-2026-73570 postdate every
    image, and Zimbra shows no version without signing in.
  - *No affected build to test*: the Joomla extensions SP Page Builder
    (CVE-2026-48908), iCagenda (CVE-2026-48939), Page Builder CK
    (CVE-2026-56290) and Balbooa Forms (CVE-2026-56291), unauthenticated
    uploads whose vendors serve old packages only to accounts (the public
    repositories carrying their names are exploit kits); Wing FTP's
    CVE-2025-47812 and CVE-2025-47813 (only the current release downloads;
    the community images come from an author offering license keys, so
    weren't used); TrueConf Server's CVE-2026-72529 and CVE-2026-72530 and
    Ahsay CBS's CVE-2026-105133 and CVE-2026-105134 (current releases,
    behind download forms); Magento's CVE-2022-24086 (before
    2.4.3-p1), Atlassian Crowd's CVE-2019-11580 (the
    pdkinstall development plugin isn't in Atlassian's 3.4.4 image, set up
    with the published starter license; its upload endpoint is 404 there),
    CrushFTP's CVE-2024-4040 (fixed in 11.1.0;
    VulnCheck's oldest image is 11.3.0), SimpleHelp's CVE-2024-57726,
    CVE-2024-57727 and CVE-2024-57728 (fixed in 5.5.8; the only image
    is VulnCheck's 5.5.15) and CVE-2026-48558 (OIDC sign-in only, which
    needs an identity provider; the proof creates accounts).
  - *Network and security appliances, reviewed without a lab (hardware or
    licensed virtual appliances, with no container image to run)*: Arista
    VeloCloud Orchestrator's CVE-2026-114625, CVE-2026-16812,
    CVE-2026-93952; Array Networks AG/vxAG ArrayOS's CVE-2023-28461; Array
    Networks ArrayOS AG's CVE-2025-66644; Aviatrix Aviatrix Controller's
    CVE-2021-40870; Aviatrix Controllers's CVE-2024-50603; Barracuda
    Networks Barracuda Email Security Gateway (ESG)'s CVE-2026-116606;
    Barracuda Networks Email Security Gateway (ESG)'s CVE-2026-151754;
    Barracuda Networks Email Security Gateway (ESG) Appliance's
    CVE-2023-2868; Barracuda Networks Multiple Products's CVE-2026-111560;
    Check Point Multiple Products's CVE-2026-93616; Check Point Quantum
    Security Gateways's CVE-2024-24919; Cisco Adaptive Security Appliance
    (ASA)'s CVE-2014-2120, CVE-2018-0296; Cisco Adaptive Security Appliance
    (ASA) and Firepower Threat Defense (FTD)'s CVE-2020-3259, CVE-2020-3452,
    CVE-2020-3580, CVE-2024-20353, CVE-2024-20481; Cisco Adaptive Security
    Appliance and Firepower Threat Defense's CVE-2023-20269; Cisco
    BroadWorks's CVE-2026-20320; Cisco Catalyst SD-WAN's CVE-2026-20182;
    Cisco Catalyst SD-WAN Controller and Manager's CVE-2026-20127; Cisco
    Catalyst SD-WAN Manager's CVE-2026-20133, CVE-2026-20262,
    CVE-2026-76504; Cisco Catalyst SD-WAN Manger's CVE-2026-20122; Cisco
    Cisco IOS XE Web UI's CVE-2023-20273; Cisco Cisco IP Phones's
    CVE-2020-3161; Cisco Expressway Series's CVE-2026-76466; Cisco HyperFlex
    HX's CVE-2021-1497, CVE-2021-1498; Cisco IOS's CVE-2008-4128; Cisco IOS
    XE Web UI's CVE-2023-20198; Cisco Identity Services Engine's
    CVE-2025-20281, CVE-2025-20337, CVE-2026-76460; Cisco Multiple
    Products's CVE-2025-20393; Cisco Prime Data Center Network Manager
    (DCNM)'s CVE-2015-0666; Cisco RV Series Routers's CVE-2019-15271; Cisco
    Secure Access Control System (ACS)'s CVE-2018-0147; Cisco Secure Email
    Gateway's CVE-2026-76461, CVE-2026-76519; Cisco Secure Firewall ASA
    Software and Cisco Secure FTD Software's CVE-2026-76418; Cisco Secure
    Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall
    Threat Defense (FTD) Software's CVE-2026-131524; Cisco Secure Firewall
    Adaptive Security Appliance (ASA) and Secure Firewall Threat Defense
    (FTD)'s CVE-2026-20349; Cisco Secure Firewall Adaptive Security
    Appliance and Secure Firewall Threat Defense's CVE-2025-20333,
    CVE-2025-20362; Cisco Secure Firewall Management Center (FMC)'s
    CVE-2026-20131, CVE-2026-20316; Cisco Secure Firewall Management Center
    (FMC) and Security Cloud Control (SCC) Firewall Management's
    CVE-2026-20079; Cisco Small Business RV Series Routers's CVE-2023-20118;
    Cisco Small Business RV160, RV260, RV340, and RV345 Series Routers's
    CVE-2022-20699, CVE-2022-20700, CVE-2022-20701, CVE-2022-20703,
    CVE-2022-20708; Cisco Small Business RV320 and RV325 Dual Gigabit WAN
    VPN Routers's CVE-2019-1652; Cisco Small Business RV320 and RV325
    Routers's CVE-2019-1653; Cisco Smart Licensing Utility's CVE-2024-20439;
    Cisco Unified Communications Manager's CVE-2026-20045, CVE-2026-20230;
    Cisco VPN Routers's CVE-2018-0125; Citrix Application Delivery
    Controller (ADC) and Gateway's CVE-2022-27518; Citrix Application
    Delivery Controller (ADC), Gateway, and SD-WAN WANOP Appliance's
    CVE-2019-19781, CVE-2020-8193, CVE-2020-8195, CVE-2020-8196; Citrix
    Content Collaboration's CVE-2023-24489; Citrix NetScaler's
    CVE-2025-7775, CVE-2026-19490, CVE-2026-3055, CVE-2026-88771,
    CVE-2026-88772, CVE-2026-88779; Citrix NetScaler ADC and Gateway's
    CVE-2025-5777, CVE-2025-6543; Citrix NetScaler ADC and NetScaler
    Gateway's CVE-2023-3519, CVE-2023-4966, CVE-2023-6548, CVE-2023-6549,
    CVE-2026-8452; Citrix NetScaler SD-WAN Enterprise, CloudBridge Virtual
    WAN, and XenMobile Server's CVE-2017-6316; Citrix SD-WAN and NetScaler's
    CVE-2019-12989, CVE-2019-12991; Citrix ShareFile's CVE-2021-22941;
    Citrix StoreFront Server's CVE-2019-13608; EG Secure Solutions SiteGuard
    Server Edition's CVE-2026-106931; F5 AI Guardrails and Red Team's
    CVE-2026-144435; F5 BIG-IP's CVE-2020-5902, CVE-2022-1388,
    CVE-2025-53521, CVE-2026-41225; F5 BIG-IP APM's CVE-2026-145717,
    CVE-2026-94127; F5 BIG-IP Configuration Utility's CVE-2023-46747,
    CVE-2023-46748; F5 BIG-IP Traffic Management Microkernel's
    CVE-2021-22991; F5 BIG-IP and BIG-IQ Centralized Management's
    CVE-2021-22986; FatPipe WARP, IPVPN, and MPVPN software's
    CVE-2021-27860; Fortinet FortiAnalyzer and FortiManager's
    CVE-2026-147577; Fortinet FortiClient EMS's CVE-2023-48788,
    CVE-2026-21643, CVE-2026-35616; Fortinet FortiMail's CVE-2026-104286;
    Fortinet FortiOS's CVE-2018-13379, CVE-2020-12812, CVE-2022-42475,
    CVE-2024-21762, CVE-2025-68686; Fortinet FortiOS and FortiADC's
    CVE-2018-13374; Fortinet FortiOS and FortiProxy's CVE-2018-13382,
    CVE-2018-13383, CVE-2024-55591, CVE-2025-24472; Fortinet FortiOS and
    FortiProxy SSL-VPN's CVE-2023-27997; Fortinet FortiSandbox's
    CVE-2026-25089, CVE-2026-39808; Fortinet Multiple Products's
    CVE-2022-40684, CVE-2024-23113, CVE-2025-32756, CVE-2025-59718,
    CVE-2026-24858; Ivanti Cloud Services Appliance's CVE-2024-8190; Ivanti
    Cloud Services Appliance (CSA)'s CVE-2024-8963, CVE-2024-9379,
    CVE-2024-9380; Ivanti Connect Secure's CVE-2026-104935, CVE-2026-111357,
    CVE-2026-118527; Ivanti Connect Secure and Policy Secure's
    CVE-2023-46805, CVE-2024-21887; Ivanti Connect Secure, Policy Secure,
    and Neurons's CVE-2024-21893; Ivanti Connect Secure, Policy Secure, and
    ZTA Gateways's CVE-2025-0282, CVE-2025-22457; Ivanti Endpoint Manager
    (EPM)'s CVE-2024-13159, CVE-2024-13160, CVE-2024-13161, CVE-2024-29824,
    CVE-2026-1603; Ivanti Endpoint Manager Cloud Service Appliance (EPM
    CSA)'s CVE-2021-44529; Ivanti Endpoint Manager Mobile (EPMM)'s
    CVE-2023-35078, CVE-2023-35081, CVE-2025-4427, CVE-2025-4428,
    CVE-2026-1281, CVE-2026-1340, CVE-2026-6973; Ivanti Endpoint Manager
    Mobile (EPMM) and MobileIron Core's CVE-2023-35082; Ivanti MobileIron
    Multiple Products's CVE-2020-15505; Ivanti Pulse Connect Secure's
    CVE-2019-11510, CVE-2020-8243, CVE-2020-8260, CVE-2021-22893,
    CVE-2021-22894, CVE-2021-22899, CVE-2021-22900; Ivanti Pulse Connect
    Secure and Pulse Policy Secure's CVE-2019-11539; Ivanti Sentry's
    CVE-2023-38035, CVE-2026-10520; Juniper Junos OS's CVE-2020-1631,
    CVE-2023-36844, CVE-2023-36845, CVE-2023-36846, CVE-2023-36847,
    CVE-2023-36851; Libraesva Email Security Gateway's CVE-2025-59689;
    N-able MailAssure's CVE-2026-134624; Palo Alto Networks Expedition's
    CVE-2024-5910, CVE-2024-9463, CVE-2024-9465; Palo Alto Networks PAN-OS's
    CVE-2017-15944, CVE-2019-1579, CVE-2020-2021, CVE-2024-0012,
    CVE-2024-3400, CVE-2024-9474, CVE-2025-0108, CVE-2025-0111,
    CVE-2026-0257, CVE-2026-0300, CVE-2026-0322, CVE-2026-0342; Progress
    Kemp LoadMaster's CVE-2024-1212; Progress LoadMaster's CVE-2026-8037;
    Pulse Secure Pulse Connect Secure's CVE-2020-8218; Soliton Systems K.K
    FileZen's CVE-2026-25108; SonicWall SMA 100 Appliances's CVE-2021-20038;
    SonicWall SMA100's CVE-2019-7481, CVE-2019-7483; SonicWall SMA100
    Appliances's CVE-2021-20035, CVE-2023-44221; SonicWall SMA1000
    Appliances's CVE-2025-23006, CVE-2026-15409, CVE-2026-15410,
    CVE-2026-83548, CVE-2026-83549; SonicWall SMA1000 appliance's
    CVE-2025-40602; SonicWall SSLVPN SMA100's CVE-2021-20016; SonicWall
    Secure Remote Access (SRA)'s CVE-2021-20028; SonicWall SonicOS's
    CVE-2020-5135, CVE-2024-40766, CVE-2024-53704; SonicWall SonicOS
    SSLVPN's CVE-2026-19868; SonicWall SonicWall Email Security's
    CVE-2021-20021, CVE-2021-20022, CVE-2021-20023; Sophos CyberoamOS's
    CVE-2020-29574; Sophos Firewall's CVE-2022-1040, CVE-2022-3236; Sophos
    SFOS's CVE-2020-12271; Sophos SG UTM's CVE-2020-25223; Sophos Web
    Appliance's CVE-2023-1671; Sophos XG Firewall's CVE-2020-15069; Symantec
    Symantec Messaging Gateway's CVE-2017-6327; VMware SD-WAN Edge's
    CVE-2018-6961; Versa Concerto's CVE-2025-34026; Versa Director's
    CVE-2024-39717; WatchGuard Firebox and XTM's CVE-2022-23176; WatchGuard
    Firebox and XTM Appliances's CVE-2022-26318; Zyxel Multiple Firewalls's
    CVE-2022-0342, CVE-2022-30525, CVE-2023-28771, CVE-2023-33009,
    CVE-2023-33010, CVE-2024-11667; Zyxel Multiple Products's
    CVE-2020-29583.
  - *Routers, NAS, cameras, phones and other device firmware, reviewed without a
    lab*: AMI MegaRAC SPx's CVE-2024-54085; ASUS RT-AX55 Routers's
    CVE-2023-39780; Alcatel OmniPCX Enterprise's CVE-2007-3010; Arcadyan
    Buffalo Firmware's CVE-2021-20090; Crestron Multiple Products's
    CVE-2019-3929; D-Link DCS-2530L and DCS-2670L Devices's CVE-2020-25078,
    CVE-2020-25079; D-Link DCS-930L Devices's CVE-2016-11021; D-Link DIR-300
    Router's CVE-2011-4723; D-Link DIR-600 Router's CVE-2014-100005; D-Link
    DIR-610 Devices's CVE-2020-9377; D-Link DIR-820 Router's CVE-2023-25280;
    D-Link DIR-820L's CVE-2022-26258; D-Link DIR-823X's CVE-2025-29635; D-Link
    DIR-825 R1 Devices's CVE-2020-29557; D-Link DNR-322L's CVE-2022-40799;
    D-Link DSL-2750B Devices's CVE-2016-20017; D-Link DSL-2760U's
    CVE-2013-5223; D-Link DWL-2600AP Access Point's CVE-2019-20500; D-Link
    Multiple Routers's CVE-2021-45382; D-Link Routers's CVE-2022-37055; DD-WRT
    DD-WRT's CVE-2021-27137; Dahua IP Camera Firmware's CVE-2021-33044,
    CVE-2021-33045; Danfoss AK-SM 800A Series's CVE-2023-25914,
    CVE-2023-25915, CVE-2025-41450; Dasan Gigabit Passive Optical Network
    (GPON) Routers's CVE-2018-10561, CVE-2018-10562; Digiever DS-2105 Pro's
    CVE-2023-52163; DrayTek Vigor Routers's CVE-2024-12987; Edimax IC-7100 IP
    Camera's CVE-2025-1316; FXC AE1021, AE1021PE's CVE-2023-49897; GeoVision
    Multiple Devices's CVE-2024-11120, CVE-2024-6047; Grandstream UCM6200's
    CVE-2020-5722; Hikvision Multiple Products's CVE-2017-7921; Hikvision
    Security cameras web server's CVE-2021-36260; InduSoft Web Studio's
    CVE-2014-0780; Intel Active Management Technology (AMT), Small Business
    Technology (SBT), and Standard Manageability's CVE-2017-5689; LG N1A1
    NAS's CVE-2018-14839; Lantronix EDS5000's CVE-2025-67038; Mitel MiCollab's
    CVE-2024-41713, CVE-2024-55550, CVE-2026-133275, CVE-2026-133303,
    CVE-2026-133311, CVE-2026-133323, CVE-2026-133324, CVE-2026-146857,
    CVE-2026-146859, CVE-2026-146879, CVE-2026-146888, CVE-2026-155111,
    CVE-2026-155112; Mitel MiCollab and MiVoice's CVE-2026-146868; Mitel
    MiVoice Connect's CVE-2022-29499, CVE-2022-40765, CVE-2022-41223; NETGEAR
    JGS516PE Devices's CVE-2020-26919; NETGEAR Multiple Devices's
    CVE-2017-6862; NETGEAR WNR2000v5 Router's CVE-2016-10174; NUUO NVRmini
    Devices's CVE-2018-14933; NUUO NVRmini2 Devices's CVE-2022-23227; Netis
    WF2419 Devices's CVE-2019-19356; Nice Linear eMerge E3-Series's
    CVE-2019-7256; PTZOptics PT30X-SDI/NDI Cameras's CVE-2024-8956,
    CVE-2024-8957; QNAP Network Attached Storage (NAS)'s CVE-2018-19943,
    CVE-2018-19949, CVE-2018-19953, CVE-2021-28799; QNAP Photo Station's
    CVE-2019-7192, CVE-2019-7194, CVE-2019-7195, CVE-2022-27593; QNAP QNAP
    Network-Attached Storage (NAS)'s CVE-2020-2509; QNAP QTS's CVE-2019-7193;
    QNAP Systems Helpdesk's CVE-2020-2506; QNAP VioStor NVR's CVE-2023-47565;
    Realtek AP-Router SDK's CVE-2021-35395; Realtek Jungle Software
    Development Kit (SDK)'s CVE-2021-35394; Reolink Multiple IP Cameras's
    CVE-2019-11001; Reolink RLC-410W IP Camera's CVE-2021-40407; Ruckus
    Wireless Multiple Products's CVE-2023-25717; Sangoma Switchvox's
    CVE-2026-9586; Schneider Electric U.motion Builder's CVE-2018-7841; Sierra
    Wireless AirLink ALEOS's CVE-2018-4063; Smartbedded Meteobridge's
    CVE-2025-4008; SolarView Compact's CVE-2022-29303; Sumavision Enhanced
    Multimedia Router (EMR)'s CVE-2020-10181; Sunhillo SureLine's
    CVE-2021-36380; Synology DiskStation Manager (DSM)'s CVE-2024-10441;
    TP-Link Multiple Routers's CVE-2023-33538, CVE-2025-9377; TP-Link
    TL-WA855RE's CVE-2020-24363; TP-Link TL-WR841N's CVE-2023-50224; TVT
    NVMS-1000's CVE-2019-20085; Tenda AC11 Router's CVE-2021-31755;
    TerraMaster TerraMaster OS's CVE-2022-24990; Trihedral VTScada (formerly
    VTS)'s CVE-2016-4523; Ubiquiti AirOS's CVE-2010-5330; Yealink Device
    Management's CVE-2021-27561; ZKTeco BioTime's CVE-2023-38950; Zyxel DSL
    CPE Devices's CVE-2024-40890, CVE-2024-40891; Zyxel EMG2926 Routers's
    CVE-2017-6884; Zyxel GS1900 Series Switches's CVE-2026-7273; Zyxel
    Multiple Network-Attached Storage (NAS) Devices's CVE-2020-9054,
    CVE-2023-27992; Zyxel P660HN-T1A Routers's CVE-2017-18368. Some of these
    can be tested after all: `test/labs/firmware` boots vendors' own firmware
    in QEMU, and those detected are in the Applications table. Tried there and
    not reproduced: DrayTek's CVE-2024-12987 (the affected firmware's download
    is encrypted), D-Link's CVE-2021-45382 (the management program of the
    DIR-810L, DIR-626L and DIR-836L crashes without its Wi-Fi driver),
    CVE-2016-20017 (the DSL-2750B's web server needs its board's driver) and
    CVE-2016-11021 (the DCS-930L's oldest download, 1.16, no longer has the
    page), and Realtek's CVE-2021-35395 (TRENDnet's TEW-736RE and TEW-820AP
    have its forms, but refuse them: the first takes only forms that its own
    pages hold, the second refused them signed in too). Looked into and left
    out: TP-Link's CVE-2020-24363 (the only proof is a factory reset),
    CVE-2023-50224 (how its request looks isn't published), CVE-2023-33538 and
    CVE-2025-9377 (signed in, and they overwrite the Wi-Fi and parental
    control settings), and NETGEAR's CVE-2016-10174 (a memory overflow); no
    affected firmware could be downloaded for D-Link's CVE-2020-9377, or
    Zyxel's NAS CVE-2020-9054 and CVE-2023-27992. The lab's README covers
    adding devices, and what can't run.
  - *Windows-only server software, reviewed without a lab (the labs run
    Linux containers)*: Arcserve Unified Data Protection (UDP)'s
    CVE-2015-4068; BQE BillQuick Web Suite's CVE-2021-42258; Checkbox
    Checkbox Survey's CVE-2021-27852; Commvault Command Center's
    CVE-2025-34028; Commvault Web Server's CVE-2025-3928; ConnectWise
    ScreenConnect's CVE-2024-1708, CVE-2024-1709, CVE-2025-3935,
    CVE-2026-84869; Dassault Systèmes DELMIA Apriso's CVE-2025-5086,
    CVE-2025-6204, CVE-2025-6205; Gladinet CentreStack's CVE-2025-30406;
    Gladinet CentreStack and Triofox's CVE-2025-11371, CVE-2025-14611;
    Gladinet Triofox's CVE-2025-12480; Kentico Kentico Xperience's
    CVE-2025-2749; Kentico Xperience's CVE-2019-10068; Kentico Xperience
    CMS's CVE-2025-2746, CVE-2025-2747; MDaemon Email Server's
    CVE-2024-11182; Microsoft .NET Framework's CVE-2026-142748; Microsoft
    .NET Framework, SharePoint, Visual Studio's CVE-2020-1147; Microsoft
    Configuration Manager's CVE-2024-43468; Microsoft Exchange's
    CVE-2021-42321; Microsoft Exchange Server's CVE-2018-8581,
    CVE-2020-0688, CVE-2020-17144, CVE-2021-26855, CVE-2021-26857,
    CVE-2021-26858, CVE-2021-27065, CVE-2021-31196, CVE-2021-31207,
    CVE-2021-33766, CVE-2021-34473, CVE-2021-34523, CVE-2022-41040,
    CVE-2022-41080, CVE-2022-41082, CVE-2023-21529, CVE-2024-21410,
    CVE-2026-145693; Microsoft HTTP Protocol Stack's CVE-2021-31166;
    Microsoft HTTP.sys's CVE-2015-1635; Microsoft Internet Information
    Services (IIS)'s CVE-2017-7269; Microsoft Microsoft's CVE-2026-42897;
    Microsoft SQL Server's CVE-2020-0618; Microsoft SharePoint's
    CVE-2019-0604, CVE-2024-38094, CVE-2025-49704, CVE-2025-49706,
    CVE-2025-53770, CVE-2026-20963, CVE-2026-50522, CVE-2026-55040,
    CVE-2026-58644, CVE-2026-65660; Microsoft SharePoint Server's
    CVE-2023-24955, CVE-2023-29357, CVE-2026-32201, CVE-2026-45659,
    CVE-2026-56164; Microsoft Skype for Business's CVE-2023-41763; Microsoft
    Windows's CVE-2025-59287, CVE-2026-105519, CVE-2026-145705; Novi Survey
    Novi Survey's CVE-2023-29492; Paessler PRTG Network Monitor's
    CVE-2018-19410, CVE-2018-9276; Progress ASP.NET AJAX and Sitefinity's
    CVE-2017-9248; Progress MOVEit Transfer's CVE-2023-34362; Progress
    Telerik Report Server's CVE-2024-4358; Progress WS_FTP Server's
    CVE-2023-40044; Progress WhatsUp Gold's CVE-2024-4885, CVE-2024-6670;
    Qlik Sense's CVE-2023-41265, CVE-2023-41266, CVE-2023-48365; Samsung
    MagicINFO 9 Server's CVE-2024-7399, CVE-2025-4632; Sitecore CMS and
    Experience Platform (XP)'s CVE-2019-9874, CVE-2019-9875; Sitecore
    Multiple Products's CVE-2025-53690; Sitecore XP's CVE-2021-42237;
    SolarWinds Orion's CVE-2020-10148; Trend Micro Apex Central's
    CVE-2022-26871; Trend Micro Apex One's CVE-2025-54948, CVE-2026-34926;
    Trend Micro Apex One and OfficeScan's CVE-2020-8599; Trend Micro Apex
    One, Apex One as a Service, and Worry-Free Business Security's
    CVE-2021-36741, CVE-2021-36742; Trimble Cityworks's CVE-2025-0994; Veeam
    Service Provider Console's CVE-2026-58072, CVE-2026-58073.
  - *Licensed enterprise platforms and virtual appliances, reviewed without
    a lab (no affected build to get: the vendors' downloads need an account,
    a contract or a trial form, or install only the current release)*:
    Accellion FTA's CVE-2021-27101, CVE-2021-27102, CVE-2021-27103,
    CVE-2021-27104; Acclaim Systems USAHERDS's CVE-2021-44207; Adobe
    Experience Manager's CVE-2025-54249; Adobe Experience Manager (AEM)
    Forms's CVE-2025-54253; Advantive VeraCore's CVE-2024-57968,
    CVE-2025-25181; BeyondTrust Privileged Remote Access (PRA) and Remote
    Support (RS)'s CVE-2024-12356, CVE-2024-12686; BeyondTrust Remote
    Support's CVE-2026-102764; BeyondTrust Remote Support (RS) and
    Privileged Remote Access (PRA)'s CVE-2026-1731; Broadcom VMware Aria
    Operations's CVE-2026-22719; Broadcom VMware vCenter's CVE-2026-59310;
    CWP Control Web Panel's CVE-2022-44877, CVE-2025-48703; Claris FileMaker
    Server's CVE-2026-86934; Cleo Multiple Products's CVE-2024-50623,
    CVE-2024-55956; Dell RecoverPoint for Virtual Machines (RP4VMs)'s
    CVE-2026-22769; ForgeRock Access Management (AM)'s CVE-2021-35464;
    Hewlett Packard (HP) OpenView Network Node Manager's CVE-2005-2773;
    Hewlett Packard (HP) ProCurve Manager (PCM), PCM+, Identity Driven
    Manager (IDM), and Application Lifecycle Management's CVE-2013-4810;
    Hewlett Packard Enterprise (HPE) OneView's CVE-2025-37164; IBM Aspera
    Faspex's CVE-2022-47986, CVE-2026-123218; IBM Data Risk Manager's
    CVE-2020-4427, CVE-2020-4428, CVE-2020-4430; IBM InfoSphere
    BigInsights's CVE-2013-3993; IBM Planning Analytics's CVE-2019-4716; IBM
    WebSphere Application Server and Server Hypervisor Edition's
    CVE-2015-7450; Kaseya Virtual System/Server Administrator (VSA)'s
    CVE-2017-18362, CVE-2018-20753, CVE-2021-30116; Micro Focus Micro Focus
    Access Manager's CVE-2021-22506; Micro Focus Operation Bridge Reporter
    (OBR)'s CVE-2021-22502; Mirasvit Mirasvit Full Page Cache Warmer's
    CVE-2026-45247; N-able N-Central's CVE-2025-8875, CVE-2025-8876; N-able
    N-central's CVE-2026-18556, CVE-2026-18577, CVE-2026-86218; NAKIVO
    Backup and Replication's CVE-2024-48248; North Grid Proself's
    CVE-2023-45727; Omnissa Workspace One UEM's CVE-2021-22054; Openwave
    Messaging Limited Webtop Media Transcoder's CVE-2026-111793; Oracle ADF
    Faces's CVE-2022-21445; Oracle Agile Product Lifecycle Management
    (PLM)'s CVE-2024-20953, CVE-2024-21287; Oracle BI Publisher (Formerly
    XML Publisher)'s CVE-2019-2616; Oracle E-Business Suite's
    CVE-2022-21587, CVE-2025-61882, CVE-2025-61884, CVE-2026-46817; Oracle
    Fusion Middleware's CVE-2012-0518, CVE-2012-3152, CVE-2021-35587,
    CVE-2025-61757; Oracle HTTP Server and Oracle Weblogic Server Proxy
    Plug-in's CVE-2026-21962; Oracle Intelligence Enterprise Edition's
    CVE-2020-14864; Oracle PeopleSoft Enterprise PeopleTools's
    CVE-2026-35273; PTC Windchill and FlexPLM's CVE-2026-12569; Perforce
    Puppet Enterprise's CVE-2026-115731; Ping Identity PingAM's
    CVE-2026-133146; Qualitia Active! Mail's CVE-2025-42599; Quest KACE
    System Management Appliance's CVE-2018-11138; Quest KACE Systems
    Management Appliance (SMA)'s CVE-2025-32975; SAP Commerce Cloud's
    CVE-2019-0344; SAP Customer Relationship Management (CRM)'s
    CVE-2018-2380; SAP Multiple Products's CVE-2022-22536; SAP NetWeaver's
    CVE-2010-5326, CVE-2016-2386, CVE-2016-2388, CVE-2016-3976,
    CVE-2016-9563, CVE-2017-12637, CVE-2020-6287, CVE-2021-38163,
    CVE-2025-31324, CVE-2025-42884, CVE-2025-42999; SAP NetWeaver AS ABAP
    and ABAP Platform's CVE-2026-120017; SAP Solution Manager's
    CVE-2020-6207; ScienceLogic SL1's CVE-2024-9537; SolarWinds Serv-U's
    CVE-2021-35247, CVE-2024-28995, CVE-2026-28318; SolarWinds Web Help
    Desk's CVE-2024-28986, CVE-2024-28987, CVE-2025-26399, CVE-2025-40536,
    CVE-2025-40551; SugarCRM Multiple Products's CVE-2023-22952; SysAid
    SysAid On-Prem's CVE-2025-2775, CVE-2025-2776; SysAid SysAid Server's
    CVE-2023-47246; TeamT5 ThreatSonar Anti-Ransomware's CVE-2024-7694;
    VMware Aria Operations for Networks's CVE-2023-20887; VMware Multiple
    Products's CVE-2020-4006, CVE-2022-22960; VMware Workspace ONE Access
    and Identity Manager's CVE-2022-22954; VMware vCenter Server's
    CVE-2021-21972, CVE-2021-21985, CVE-2021-22005, CVE-2021-22017; VMware
    vCenter Server and Cloud Foundation's CVE-2021-21973; VMware vRealize
    Operations Manager API's CVE-2021-21975; Vanderbilt University Research
    Electronic Data Capture (REDCap)'s CVE-2026-90817; WebPros cPanel & WHM
    and WP2 (WordPress Squared)'s CVE-2026-41940.
  - *Cloud services, reviewed without a lab (nothing to install)*: Microsoft
    Azure API Management (APIM)'s CVE-2026-139934; Microsoft Partner
    Center's CVE-2024-49035; Microsoft Power Pages's CVE-2025-24989;
    Optimizely Web Experimentation's CVE-2026-132224; ServiceNow Utah,
    Vancouver, and Washington DC Now Platform's CVE-2024-4879,
    CVE-2024-5217; TeleMessage TM SGNL's CVE-2025-48927, CVE-2025-48928;
    Twilio Authy's CVE-2024-39891.
  - *Not told apart yet*: FortiWeb's CVE-2025-25257 (VulnCheck's 7.6.3
    refused every Fabric token at once, never querying it) and
    CVE-2026-142383 (7.6.5 and later, which have no image), Splunk Enterprise's CVE-2026-20253 (the
    PostgreSQL sidecar's file endpoint isn't published, its HTTP services
    listen on loopback in Splunk's image, and Splunk 10's login page shows
    a build hash, not a version), Craft CMS's CVE-2025-23209 (code from a
    security key the attacker already has) and CVE-2025-35939 (a return
    URL written to the PHP session file, which the server never shows),
    MLflow's CVE-2026-64849 (a redirect's target is
    what differs), Tomcat's CVE-2023-45648 (trailer headers, through a
    proxy), Jenkins' CVE-2015-5317 (1.x), Ray's CVE-2025-62593, React
    Native CLI's CVE-2025-11953 (Metro's open-url runs an executable on
    Linux), PHP's CVE-2026-109619.

Keep this current: a new check for a CVE, or a lab that validates one,
adds its row.

## Web servers and proxies

### Apache httpd

| CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|
| CVE-2021-41773, CVE-2021-42013 | Path traversal and code execution | `app.apache.cve-2021-41773` | `apps.apache.traversal`, safe | Probe |
| CVE-2021-41773, CVE-2021-42013 | The same traversal, files read through `/cgi-bin/` (`%2e%2e`, `%%32%65`) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.4.49, 2.4.50) |
| CVE-2021-40438 | mod_proxy SSRF | `app.apache.cve-2021-40438` | `apps.apache.proxy-ssrf`, safe | Probe |
| CVE-2024-38475 | mod_rewrite: a back-reference's `%3F` cuts the rule's suffix off, a file outside the document root served (`/usr/share`, granted on Debian and Ubuntu) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.4.59) |
| CVE-2024-38474 | mod_rewrite: an encoded `?` in a back-reference truncates the substitution (the `%3F` of the same request as CVE-2024-38475, both fixed in 2.4.60) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.4.59, `test/labs/apache-rewrite`) |
| CVE-2017-9798 | Optionsbleed | `http.apache.optionsbleed` | `http.optionsbleed`, safe | Probe |
| CVE-2025-49812 | Opossum: an HTTP Upgrade to TLS accepted | `tls.opossum` | `tls.opossum`, safe | Probe |
| CVE-2016-5387 | httpoxy | `http.httpoxy` | `http.httpoxy`, safe | Weakness |
| CVE-2022-22720 | Pause-based desync | `http.desync.pause` | `http.desync`, intrusive | Generic, validated (2.4.52) |
| CVE-2017-15715 | `<FilesMatch "\.php$">` matches a name ending `.php` and a newline (an upload named by a form field, run) | `http.upload.executed` | `http.upload`, intrusive | Generic, validated (2.4.10) |

### Apache Tomcat

| CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|
| CVE-2017-12615, CVE-2017-12617 | JSP upload by PUT | `app.tomcat.put-rce` | `apps.tomcat.put`, intrusive | Probe |
| CVE-2025-24813 | Session deserialization by partial PUT | `app.tomcat.cve-2025-24813` | `apps.tomcat.partial-put`, intrusive | Probe |
| CVE-2025-55752 | RewriteValve path traversal to WEB-INF | `app.tomcat.cve-2025-55752` | `apps.tomcat.rewrite`, safe | Probe |
| CVE-2019-0232 | CGI command injection | `app.tomcat.cgi-rce` | `apps.tomcat.cgi`, safe | Probe |
| CVE-2020-1938 | Ghostcat: AJP file inclusion (WEB-INF/web.xml) | `app.tomcat.cve-2020-1938` | `apps.tomcat.ghostcat`, safe | Probe, validated (9.0.30) |
| CVE-2016-5388 | httpoxy | `http.httpoxy` | `http.httpoxy`, safe | Weakness |
| CVE-2018-11784 | The default servlet redirects a directory to the path as asked for, `//<host>/%2e%2e/<dir>` kept (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (9.0.11) |

### Varnish, HAProxy, Citrix NetScaler

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Varnish | CVE-2021-36740 | HTTP/2 request smuggling (H2.CL) | `http.smuggling` | `http.smuggling.h2`, dangerous | Generic, validated (6.6.0) |
| Varnish | CVE-2022-23959 | Pause-based desync on synthetic responses | `http.desync.pause` | `http.desync`, intrusive | Generic, validated (7.0.1) |
| HAProxy | CVE-2019-18277 | Request smuggling in legacy mode | `http.smuggling` | `http.smuggling`, intrusive | Generic, validated (2.0.5) |
| HAProxy | CVE-2021-40346 | HTX: a header name over 255 characters overflows, the body sent with no length (CL.0): a smuggled GET answered to the next request | `http.smuggling` | `http.smuggling`, dangerous | Generic, validated (2.0.24, behind a keep-alive server) |
| Citrix NetScaler | CVE-2007-6192 | Internal address in the load-balancing cookie | `http.cookies.netscaler.ip-disclosure` | `http.cookies`, passive | Probe |

### Eclipse Jetty, GlassFish, WebLogic, Openfire, uWSGI, nginx

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Eclipse Jetty | CVE-2021-28169 | ConcatServlet serves WEB-INF through a double-encoded W (reads web.xml) | `app.jetty.cve-2021-28169` | `apps.jetty-concat`, safe | Probe, validated (9.4.40) |
| Eclipse Jetty | CVE-2021-28164 | WEB-INF served through `%2e` (reads web.xml) | `app.jetty.cve-2021-28164` | `apps.jetty-webinf`, safe | Probe, validated (9.4.37) |
| Eclipse Jetty | CVE-2021-34429 | WEB-INF served through `%u002e` and `.%00` (reads web.xml) | `app.jetty.cve-2021-34429` | `apps.jetty-webinf`, safe | Probe, validated (9.4.37, 9.4.40) |
| Eclipse Jetty | CVE-2021-28164, CVE-2021-34429 | The same, found through disguised dot segments on Java | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (9.4.37, 9.4.40) |
| Oracle WebLogic | CVE-2020-14882 | The console served signed in through `/console/css/%252e%252e%252f` (reads its home page) | `app.weblogic.cve-2020-14882` | `apps.weblogic`, safe | Probe, validated (10.3.6, 12.2.1.3) |
| Oracle WebLogic | CVE-2017-10271 | wls-wsat's XMLDecoder runs a described call (a DNS lookup) | `app.weblogic.cve-2017-10271` | `apps.weblogic`, safe (firm; certain with `--oob`) | Probe, validated (10.3.6) |
| Oracle WebLogic | CVE-2017-10271 | The same, from a WorkContext given as `--data` (an XMLDecoder lookup with `--oob`) | `inject.deserialization` | `inject.deserialization`, intrusive (with `--oob`) | Generic, validated (10.3.6) |
| Oracle WebLogic | CVE-2020-14883 | Past the console bypass, a `handle` builds Spring's FileSystemXmlApplicationContext, which fetches a URL (`--oob`) | `app.weblogic.cve-2020-14883` | `apps.weblogic`, safe (`--oob`) | Probe, validated (10.3.6, 12.2.1.3; no patched build to compare) |
| Oracle WebLogic | CVE-2020-14750 | The November 2020 bypass of CVE-2020-14882's fix: a server without either patch is found by the same request; one with October's alone isn't | `app.weblogic.cve-2020-14882` | `apps.weblogic`, safe | Probe, validated (unpatched 10.3.6, 12.2.1.3) |
| Oracle WebLogic | CVE-2019-2725 | `_async`'s XMLDecoder WorkContext fetches a URL it describes (`--oob`) | `app.weblogic.cve-2019-2725` | `apps.weblogic`, safe (`--oob`) | Probe, validated (10.3.6) |
| Oracle WebLogic | CVE-2017-3506 | wls-wsat's XMLDecoder, before the April 2017 patch: CVE-2017-10271 bypassed that patch, so a server without it is found by the same request | `app.weblogic.cve-2017-10271` | `apps.weblogic`, safe | Probe, validated (10.3.6) |
| Oracle WebLogic | CVE-2014-4210 | UDDI Explorer's search fetches `operator=` (a closed port's connection error; the lookup with `--oob`) | `inject.ssrf` | `inject.ssrf`, safe (certain with `--oob`) | Generic, validated (10.3.6) |
| Openfire | CVE-2023-32315 | The admin console reached from `/setup/` through `%u002e%u002e` (its log viewer; the log not kept) | `app.openfire.cve-2023-32315` | `apps.openfire`, safe | Probe, validated (4.7.4) |
| GlassFish | CVE-2017-1000028 | The admin listener's `/theme/` climbs with overlong UTF-8 dots (reads /etc/passwd) | `app.glassfish.cve-2017-1000028` | `apps.glassfish-traversal`, safe | Probe, validated (4.1) |
| GlassFish | CVE-2017-1000028 | The same, from `/theme/META-INF/` (overlong UTF-8 dots) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (4.1) |
| nginx | CVE-2017-7529 | Range filter overflow reads a cached response's file header (only the `KEY:` line kept) | `app.nginx.cve-2017-7529` | `apps.nginx-range`, safe (cached pages only) | Probe, validated (1.13.2) |
| Embedthis Appweb | CVE-2018-8715 | Digest (and form) authentication passed by a header naming a user and nothing else | `app.digest-auth-bypass` | `apps.digest-bypass`, safe | Weakness, validated (7.0.1) |
| uWSGI (PHP plugin) | CVE-2018-7490 | Files outside the root through `..%2f` (reads /etc/passwd) | `app.encoded-slash-traversal` | `apps.encoded-traversal`, safe | Weakness, validated (2.0.16) |
| uWSGI (PHP plugin) | CVE-2018-7490 | The same, from the root | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.0.16) |

## Languages, runtimes, and frameworks

### Java

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| H2 (web console) | CVE-2022-23221 | `FORBID_CREATION` undone; an in-memory database's INIT computes a product into an error | `app.h2.cve-2022-23221` | `apps.h2-console`, safe | Probe, validated (2.0.204, 2.0.206) |
| H2 (web console) | CVE-2018-10054 | An in-memory database's INIT runs (a computed error) | `app.h2.cve-2018-10054` | `apps.h2-console`, safe | Probe, validated (1.4.197) |
| H2 (web console) | CVE-2021-42392 | JNDI through the `javax.naming.InitialContext` driver | `app.h2.cve-2021-42392` | `apps.h2-console`, safe (`--oob`: an LDAP lookup) | Probe, validated (1.4.197, 2.0.204) |
| Apache Flink | CVE-2020-17519 | The log handler reads any file (`..%252f`, /etc/passwd) | `app.flink.cve-2020-17519` | `apps.flink`, safe | Probe, validated (1.11.2) |
| Apache Flink | CVE-2020-17519 | The same, from `/jobmanager/logs/` (the product catalog names it) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (1.11.2) |
| Apache Flink | CVE-2020-17518 | A jar upload named `../../tmp/yw<random>.txt` is written there (read back through CVE-2020-17519; the marker stays) | `app.flink.cve-2020-17518` | `apps.flink`, intrusive | Probe, validated (1.11.2) |
| Spring Security | CVE-2022-22978 | Regex matchers miss a trailing `%0a`/`%0d` (a guarded page served) | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (5.6.3) |
| Apache ActiveMQ 6 | CVE-2024-32114 | Jolokia and the message API without credentials (Jolokia's version read) | `app.activemq.cve-2024-32114` | `apps.activemq-api`, safe | Probe, validated (6.1.1) |
| JBoss AS / EAP 5 | CVE-2017-12149 | `/invoker/readonly` deserializes the body | `app.jboss.cve-2017-12149` | `apps.jboss-invoker`, safe (firm: a harmless object read; certain with `--oob`: URLDNS) | Probe, validated (AS 6.1.0) |
| JBoss | CVE-2015-7501 | The JMX and EJB invoker servlets deserialize the body | `app.jboss.cve-2015-7501` | `apps.jboss-invoker`, safe (firm; certain with `--oob`: URLDNS) | Probe, validated (AS 6.1.0) |
| JBoss EAP | CVE-2010-0738 | The JMX console's constraint names only GET and POST: HEAD gets the console (its page's length, where GET is refused) | `http.forbidden.bypass` | `http.forbidden-bypass`, safe (firm) | Generic, validated (EAP 5.0's constraint on AS 6.1) |
| JBoss | CVE-2010-1428 | The status servlet (`/status`) answers anyone, even where the JMX console is secured | `http.files.jboss-status` | `discovery.files`, safe | Generic, validated (AS 4.0.5) |
| Apache Shiro | CVE-2010-3863 | Paths compared uncanonicalized (`/./page` passes the rules) | `app.shiro.cve-2010-3863` | `apps.shiro-bypass`, safe | Probe, validated (1.0.0) |
| Apache Shiro | CVE-2010-3863 | The same, `/./page` for a page that redirects to sign in | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.0.0) |
| Apache Shiro | CVE-2020-1957 | Authentication bypass (`/yawast/..;/page`) | `app.shiro.cve-2020-1957` | `apps.shiro-bypass`, safe | Probe, validated (1.5.1) |
| Apache Shiro | CVE-2020-1957 | The same, `/yw/..;/page` for a page that redirects to sign in | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.5.1) |
| Apache Shiro | CVE-2020-11989 | A slash encoded twice in the last segment, under a one-segment rule (`/admin/*`) | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.5.2) |
| Apache Shiro | CVE-2020-13933 | `%3b` before the last segment, under a one-segment rule | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.5.3) |
| Apache Shiro | CVE-2020-17523 | A segment of spaces (`/admin/%20`), under a one-segment rule | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.6.0, 1.7.0) |
| GeoServer (GeoTools) | CVE-2024-36401 | Property names evaluated as JXPath (a Locale it can't cast) | `app.geoserver.cve-2024-36401` | `apps.geoserver`, safe | Probe, validated (2.23.2) |
| GeoServer (GeoTools) | CVE-2023-25157 | OGC filter functions reach a JDBC store's SQL unescaped (a cast error naming a computed text) | `app.geoserver.cve-2023-25157` | `apps.geoserver-sqli`, safe | Probe, validated (2.22.1) |
| GeoServer | CVE-2021-40822 | TestWfsPost fetches URLs on its own host, any port (its page through the loopback address; the product catalog gives the form) | `inject.ssrf` | `inject.ssrf`, intrusive (a form) | Generic, validated (2.19.1) |
| GeoServer | CVE-2025-58360 | A WMS GetMap request whose SLD body resolves external entities (the product catalog gives the request) | `inject.xxe` | `inject.xxe`, intrusive | Generic, validated (2.25.2) |
| GeoServer (JAI-EXT) | CVE-2022-24816 | A Jiffle script closes its comment into Java (a class throwing a computed product) | `app.geoserver.cve-2022-24816` | `apps.geoserver-jiffle`, safe | Probe, validated (2.17.2) |
| GeoServer | CVE-2026-129243 | A service name with a prefix (`x/WFS`) escapes the service rules (DropStoredQuery of a query that doesn't exist answered, refused as `WFS`) | `app.geoserver.cve-2026-129243` | `apps.geoserver-service`, safe | Probe, validated (2.28.5) |
| PaperCut NG/MF | CVE-2023-27350 | The setup wizard's Setup Complete page (its Login signs in as the administrator) served without a session on a set-up server | `app.papercut.cve-2023-27350` | `apps.papercut`, safe | Probe, validated (22.0.8, 22.1.1) |
| PaperCut NG/MF | CVE-2023-27351 | Fixed in the same releases as CVE-2023-27350: reported with it | `app.papercut.cve-2023-27351` | `apps.papercut`, safe | Version, validated (22.0.8, 22.1.1) |
| PaperCut NG/MF | CVE-2026-81578 | A build number (on the login page's stylesheets) older than 24.0, so before 24.1.10, 25.0.13 and 26.0.5; newer builds missed | `app.papercut.cve-2026-81578` | `apps.papercut`, safe | Version, validated (22.0.8, 22.1.1; no fixed image) |
| PaperCut NG/MF | CVE-2026-82078 | The same build number | `app.papercut.cve-2026-82078` | `apps.papercut`, safe | Version, validated (22.0.8, 22.1.1; no fixed image) |
| SmarterTools SmarterMail | CVE-2025-52691 | The build `/api/v1/licensing/about` answers, before 9413 (the proof is a write) | `app.smartermail.cve-2025-52691` | `apps.smartermail`, safe | Version, validated (9406; no fixed image) |
| SmarterTools SmarterMail | CVE-2026-23760 | The same build, before 9511 (the proof changes the administrator's password) | `app.smartermail.cve-2026-23760` | `apps.smartermail`, safe | Version, validated (9406; no fixed image) |
| SmarterTools SmarterMail | CVE-2026-24423 | The same build, before 9511 (the proof runs a hub's commands) | `app.smartermail.cve-2026-24423` | `apps.smartermail`, safe | Version, validated (9406; no fixed image) |
| Zoho ManageEngine Password Manager Pro, PAM360, Access Manager Plus | CVE-2022-35405 | `/xmlrpc` passes a serializable parameter (a stream header and junk) to Java deserialization: "invalid type code" | `app.manageengine.cve-2022-35405` | `apps.manageengine-xmlrpc`, safe | Probe, validated (PMP 12100, 12101) |
| Zoho ManageEngine ServiceDesk Plus | CVE-2021-44077 | The build stamped on the login page's assets, before 11306 (the proof uploads a file that runs) | `app.manageengine-sdp.cve-2021-44077` | `apps.manageengine-sdp`, safe | Version, validated (11305, 11306) |
| Zoho ManageEngine ServiceDesk Plus | CVE-2021-37415 | The same build, before 11302 | `app.manageengine-sdp.cve-2021-37415` | `apps.manageengine-sdp`, safe | Version (unit tests; 11305 and 11306 are both past it) |
| Zoho ManageEngine ServiceDesk Plus | CVE-2019-8394 | The same build, before 10.0 build 10012 (the proof uploads a file) | `app.manageengine-sdp.cve-2019-8394` | `apps.manageengine-sdp`, safe | Version (unit tests) |
| Adobe Commerce / Magento | CVE-2024-34102 | CosmicSting: an address's sourceData XML, sent to the guest cart's shipping estimate, fetches a DTD from the out-of-band host (`--oob`) | `app.magento.cve-2024-34102` | `apps.magento`, safe (`--oob`) | Probe, validated (2.4.7; no fixed image) |
| Plex Media Server | CVE-2026-96652 | The timeline takes a URL as its protocol from a client with any token (firm: the fix refuses it); with `--oob`, the server's request to it | `app.plex.cve-2026-96652` | `apps.plex`, safe | Probe, validated (1.43.2, 1.43.3.10861) |
| Plex Media Server | CVE-2026-96654 | The rest of Plex2Shell, from `/identity`'s version, before 1.43.3.10861 (the proof sends the owner's token away) | `app.plex.cve-2026-96654` | `apps.plex`, safe | Version, validated (1.43.2, 1.43.3.10861) |
| Plex Media Server | CVE-2026-96655 | The transcoder's SSRF, from the version | `app.plex.cve-2026-96655` | `apps.plex`, safe | Version, validated (1.43.2, 1.43.3.10861) |
| Plex Media Server | CVE-2026-96656 | The transcoder's file write, from the version (the proof is a write) | `app.plex.cve-2026-96656` | `apps.plex`, safe | Version, validated (1.43.2, 1.43.3.10861) |
| Liferay Portal | CVE-2024-25608 | forward_jsp.jsp's FORWARD_URL redirected to another host past escapeRedirect, with a U+FFFD before the portal's own | `app.liferay.cve-2024-25608` | `apps.liferay`, safe | Probe, validated (7.4.3.18, 7.4.3.19) |
| Liferay Portal | CVE-2025-4388 | The marketplace's icon.jsp writes iconURL unescaped (a random element) | `app.liferay.cve-2025-4388` | `apps.liferay`, safe | Probe, validated (7.4.3.19, 7.4.3.132) |
| Liferay Portal | CVE-2025-4576 | Blogs' entry_cover_image_caption.jsp writes coverImageURL unescaped (a random element) | `app.liferay.cve-2025-4576` | `apps.liferay`, safe | Probe, validated (7.4.3.18, 7.4.3.132; no fixed Community Edition build) |
| Liferay Portal | CVE-2020-7961 | JSONWS builds the class a parameter names (c3p0's setter parse error names a marker; nothing deserialized) | `app.liferay.cve-2020-7961` | `apps.liferay-jsonws`, safe | Probe, validated (7.2.0 GA1) |
| Mirth Connect | CVE-2023-43208 | XStream parses the API's body before the login check (commons-collections' inert ConstantTransformer parsed, a missing class not) | `app.mirth.cve-2023-43208` | `apps.mirth-connect`, safe | Probe, validated (4.4.0) |
| Spring Cloud Gateway | CVE-2022-22947 | SpEL in a route added through the actuator (a computed product; the route removed) | `app.spring-cloud-gateway.cve-2022-22947` | `apps.spring-cloud-gateway`, dangerous (safe: a note on the actuator) | Probe, validated (3.1.0) |
| Spring Cloud Config | CVE-2020-5410 | An application name encoded twice climbs out of the configuration directory (/etc/passwd as properties) | `app.spring-cloud-config.cve-2020-5410` | `apps.spring-cloud-config`, safe | Probe, validated (2.2.1, 2.2.2) |
| Spring Framework (on Jetty) | CVE-2025-41242 | Static resources climb out through UTF-8 truncated to `.%u002e` (reads /etc/passwd) | `app.spring.cve-2025-41242` | `apps.spring-jetty-traversal`, safe | Probe, validated (6.1.5) |
| Spring Framework (on Jetty) | CVE-2025-41242 | The same segments, from the root (Java only) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (6.1.5) |
| Spring Framework (functional web) | CVE-2024-38816 | `RouterFunctions.resources` on a directory: a `.` and encoded slashes before the climb (empty segments its check counted as directories) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (6.1.12) |
| Elasticsearch | CVE-2015-3337 | Site plugins serve files through `../` (reads /etc/passwd) | `app.elasticsearch.cve-2015-3337` | `apps.elasticsearch-plugin`, safe | Probe, validated (1.4.4) |
| Elasticsearch | CVE-2015-3337 | The same, from `/_plugin/head/` (the product catalog names it) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (1.4.4) |
| Apache Struts 2 | CVE-2013-2251 | S2-016: OGNL after a `redirect:` prefix (a computed redirect) | `app.struts.cve-2013-2251` | `apps.struts`, safe | Probe, validated (2.3.13) |
| Apache Struts 2 | CVE-2020-17530 | S2-061 (and S2-059): tag attributes evaluate `%{param}` again (a computed attribute) | `app.struts.cve-2020-17530` | `apps.struts`, safe | Probe, validated (2.5.25) |
| Apache Struts 2 | CVE-2016-3081 | S2-032: OGNL in a `method:` parameter (a computed header) | `app.struts.cve-2016-3081` | `apps.struts`, safe | Probe, validated (2.3.28) |
| Apache Struts 2 | CVE-2017-5638 | S2-045: OGNL in the Content-Type (a computed header) | `app.struts.cve-2017-5638` | `apps.struts`, safe | Probe, validated (2.3.30) |
| Apache Struts 2 | CVE-2007-4556 | S2-001: a form redisplayed after failed validation evaluates its values as `%{...}` (a computed product) | `inject.el` | `inject.ssti`, intrusive (a form) | Generic, validated (2.0.1) |
| Apache Struts 2 | CVE-2017-12611 | S2-053: a Freemarker tag built from a form value evaluates `%{...}` (a computed product) | `inject.el` | `inject.ssti`, intrusive (a form) | Generic, validated (S2-053's example) |
| Apache Struts 2 | CVE-2012-0838 | S2-007: a type conversion error evaluates the value in a quoted string (`' + (a*b) + '`) | `inject.el` | `inject.ssti`, intrusive (a form) | Generic, validated (S2-007's example) |
| Apache Struts 2 | CVE-2012-0391 | S2-008: the ExceptionDelegator evaluates a value that fails type conversion (the S2-007 form; fixed in 2.2.3.1 too) | `inject.el` | `inject.ssti`, intrusive (a form) | Generic, validated (S2-007's example, `test/labs/struts-ognl`) |
| Apache Struts 2 | CVE-2013-1965 | S2-012: a redirect result evaluates the value into its URL (the product in the Location) | `inject.el` | `inject.ssti`, intrusive (a form) | Generic, validated (S2-012's example) |
| Apache Struts 2 | CVE-2013-1966 | S2-013: links that include the query evaluate it (a computed product) | `inject.ssti` | `inject.ssti`, safe | Generic, validated (S2-013's example) |
| Apache Struts 2 | CVE-2017-9791 | S2-048: the Struts 1 plugin's message evaluates a form value (a computed product; the form filled) | `inject.ssti` | `inject.ssti`, intrusive (a form) | Generic, validated (2.3.32) |
| Apache Struts 2 | CVE-2017-9805 | S2-052: the REST plugin's XStream deserializes the body (a class looked up by name) | `inject.deserialization` | `inject.deserialization`, intrusive (an XML body) | Generic, validated (2.5.12) |
| Apache Struts 2 | CVE-2019-0230 | S2-059: a tag's `id` evaluated again (a computed product) | `inject.el` | `inject.ssti`, safe | Generic, validated (2.5.16) |
| Spring Security OAuth | CVE-2016-4977 | The authorization error page evaluates `${...}` in `response_type` and `redirect_uri` (a computed product) | `inject.ssti` | `inject.ssti`, safe | Generic, validated (2.0.8) |
| Apache Struts 2 | CVE-2018-11776 | S2-057: OGNL in the namespace (a computed redirect) | `app.struts.cve-2018-11776` | `apps.struts`, safe | Probe, validated (2.3.34) |
| Apache Struts 2 | CVE-2023-50164 | S2-066: the upload sent under the input's name capitalized keeps `fileFileName`'s `../` (a marker served outside `upload/`) | `app.struts.cve-2023-50164` | `apps.struts-upload`, intrusive (the marker file stays) | Probe, validated (2.5.32) |
| Apache Struts 2 | CVE-2024-53677 | S2-067: `top.fileFileName` sets the saved name (the old upload interceptor, 6.4.0 included) | `app.struts.cve-2024-53677` | `apps.struts-upload`, intrusive (likewise) | Probe, validated (2.5.32, 2.5.33, 6.4.0) |
| Spring Cloud Function | CVE-2022-22963 | SpEL in the routing-expression header | `app.spring-cloud-function.cve-2022-22963` | `apps.spring-cloud-function`, safe (`--oob`: a Java DNS lookup); intrusive (timed sleeps) | Probe, validated (3.2.2) |
| Apache ActiveMQ | CVE-2023-46604 | OpenWire class instantiation | `app.activemq.cve-2023-46604` | `apps.activemq`, safe (firm from the version; certain with `--oob`: the broker fetches a URL) | Probe, validated (5.17.3) |
| Apache ActiveMQ | CVE-2016-3088 | The console's fileserver stores what anyone PUTs (a marker served back, then deleted; nothing moved) | `app.activemq.cve-2016-3088` | `apps.activemq-fileserver`, intrusive | Probe, validated (5.11.1) |
| Apache ActiveMQ | CVE-2026-34197 | Jolokia's addNetworkConnector takes a vm:// URI that loads a Spring file from a URL (the connector removed at once; the URL fetched with `--oob`; admin:admin tried when refused) | `app.activemq.cve-2026-34197` | `apps.activemq-jolokia`, dangerous | Probe, validated (6.2.2) |
| Log4j | CVE-2021-44228 | Log4Shell (out of band; needs `--oob`) | `app.log4j.cve-2021-44228` | `apps.log4shell`, safe | Probe |
| Apache Commons Text | CVE-2022-42889 | Text4Shell | `app.commons-text.cve-2022-42889` | `apps.text4shell`, safe | Probe |
| Spring Framework | CVE-2022-22965 | Spring4Shell | `app.spring.cve-2022-22965` | `apps.spring4shell`, safe | Probe |
| Apache Shiro | CVE-2016-4437 | rememberMe deserialization with a published key | `inject.deserialization` | `inject.deserialization`, safe | Probe |
| Jackson | CVE-2017-7525 | Polymorphic deserialization (default typing) | `inject.deserialization` | `inject.deserialization`, safe | Generic, validated (2.8.8) |
| XStream | CVE-2021-21351 | Deserialization of an XML body | `inject.deserialization` | `inject.deserialization`, safe | Generic, validated (1.4.15) |
| XStream | CVE-2021-29505 | The RegistryImpl_Stub chain, past the deny list, looks up the out-of-band host (keyed apart from the structural finding) | `inject.deserialization` | `inject.deserialization`, intrusive (an XML body; `--oob`) | Generic, validated (1.4.16) |
| fastjson | CVE-2017-18349 | `@type` deserialization (1.2.24 and earlier; and the 1.2.47 bypass through `java.lang.Class`) | `inject.deserialization` | `inject.deserialization`, intrusive (a JSON body) | Generic, validated (1.2.24, 1.2.45) |

### PHP

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| PHP 8.1.0-dev | (no CVE) | The zerodium backdoor in php-src: `User-Agentt` runs as PHP (echoes a marker and a product) | `app.php.zerodium-backdoor` | `apps.php-backdoor`, safe | Probe, validated |
| ThinkPHP 5 | CVE-2018-20062 | The invokefunction route calls any function (md5 of a marker) | `app.thinkphp.cve-2018-20062` | `apps.thinkphp`, safe | Probe, validated (5.0.20) |
| ThinkPHP 5 (Open Source BMS and other products) | CVE-2019-9082 | The same invokefunction route, in products built on ThinkPHP 5 | `app.thinkphp.cve-2018-20062` | `apps.thinkphp`, safe | Probe, validated (5.0.20, `test/labs/thinkphp`) |
| ThinkPHP 5.0 | (no CVE) | The `_method` override runs request filters (md5 of a marker) | `app.thinkphp.method-override-rce` | `apps.thinkphp`, safe | Probe, validated (5.0.23) |
| PHP (CGI) | CVE-2012-1823 | Query string as php-cgi's arguments (`?-s` shows the source) | `app.php.cve-2012-1823` | `apps.php-cgi`, safe | Probe, validated (5.4.1) |
| PHP-FPM | CVE-2019-11043 | Remote code execution through `PATH_INFO` | `app.php-fpm.cve-2019-11043` | `apps.php-fpm`, intrusive | Probe |
| PHPUnit | CVE-2017-9841 | `eval-stdin.php` runs posted code | `app.phpunit.cve-2017-9841` | `apps.phpunit`, safe | Probe |
| Laravel Ignition | CVE-2021-3129 | The debug page's solutions endpoint, which runs code | `app.laravel.ignition` | `discovery.files`, safe | Probe (exposure) |
| PHP | CVE-2016-5385 | httpoxy | `http.httpoxy` | `http.httpoxy`, safe | Weakness |
| PHP | CVE-2018-19518 | `imap_open` hands the host to rsh: `-oProxyCommand` runs a command (an out-of-band lookup) | `inject.cmdi` | `inject.cmdi`, intrusive (a form; `--oob`) | Generic, validated (5.6.38) |

### Ruby, Python, Go, Node.js

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Django | CVE-2018-14574 | `CommonMiddleware` redirects `//host` to `//host/` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (2.0.7) |
| Jupyter Notebook | CVE-2020-26215 | Its trailing-slash handler redirects `//<host>/` to `//<host>` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (6.1.4) |
| serve-static (Express) | CVE-2015-1164 | Its directory redirect keeps `//<host>/%2e%2e` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (1.7.1) |
| aiohttp | CVE-2021-21330 | `normalize_path_middleware` redirects `//<host>` to `//<host>/` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (3.7.3) |
| Python http.server | CVE-2021-28861 | Its directory redirect keeps `//<host>/%2e%2e` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (3.10.5) |
| Koa | CVE-2025-8129 | `ctx.redirect('back')` takes the Referer as given (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (2.16.1) |
| Koa | CVE-2025-62595 | The same past 2.16.2's fix, through a protocol-relative Referer | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (2.16.2) |
| fastify-static | CVE-2021-22963 | With `redirect: true`, its directory redirect keeps `//<host>/%2e%2e` (an open redirect) | `inject.redirect.open` | `inject.redirect`, safe | Generic, validated (4.2.3) |
| st (Node.js) | CVE-2014-3744 | `%2e%2e` and `%2f` climb out of the served directory (reads /etc/passwd) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (0.2.4) |
| serve (Node.js) | CVE-2018-3712 | `%2e%2e` lists any directory (its files refused): the listing of /etc | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (6.4.8) |
| Django | CVE-2022-34265 | `Trunc()`/`Extract()` kind reaches SQL (PostgreSQL) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (4.0.5) |
| Django | CVE-2022-28346 | `annotate()`'s column alias from the request reaches SQL (a double quote) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (2.2.3, 2.2.4, 4.0.3) |
| Django | CVE-2019-14234 | A JSON field's key from the request reaches SQL, in a filter and in `values()` (PostgreSQL) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (2.2.3) |
| Django | CVE-2020-7471 | `StringAgg`'s delimiter put in SQL unescaped (PostgreSQL) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (3.0.2) |
| FastAPI | CVE-2021-32677 | A JSON body read whatever its content type: a cookie-authenticated API answers it sent as `text/plain` from another site | `http.csrf.json-as-text` | `http.csrf-validation`, intrusive | Generic, validated (0.65.1) |
| SQLAlchemy | CVE-2019-7164 | A plain string given to `order_by()` taken as SQL (boolean-based) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (1.2.17) |
| SQLAlchemy | CVE-2019-7548 | The same, `group_by()` | `inject.sqli` | `inject.sqli`, safe | Generic, validated (1.2.17) |
| Supervisor | CVE-2017-11610 | XML-RPC method names walk into Python modules (`os.path.basename` returns a marker) | `app.supervisor.cve-2017-11610` | `apps.supervisor`, safe | Probe, validated (3.3.2) |
| aiohttp | CVE-2024-23334 | A `follow_symlinks` static route climbs out (reads /etc/passwd) | `app.aiohttp.cve-2024-23334` | `apps.aiohttp-static`, safe | Probe, validated (3.9.1) |
| aiohttp | CVE-2024-23334 | The same, through `/static/` as written | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (3.9.1) |
| Rails (Sprockets) | CVE-2018-3760 | The live asset server reads any file (`file://` and `%252e%252e`) | `app.sprockets.cve-2018-3760` | `apps.sprockets`, safe | Probe, validated (3.7.1) |
| Node.js 8.5.0 | CVE-2017-14849 | `path.normalize` lets express.static climb out (reads /etc/passwd) | `app.node.cve-2017-14849` | `apps.node-traversal`, safe | Probe, validated (8.5.0) |
| Node.js 8.5.0 | CVE-2017-14849 | The same, through a detour (`../../../../yw/../../../../../`) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (8.5.0) |
| Rails | CVE-2019-5418 | File content disclosure through `Accept` | `app.rails.cve-2019-5418` | `apps.rails`, safe | Probe, validated (5.2.2) |
| Rails | CVE-2016-0752 | `render` given a path out of `app/views` (`/etc/passwd`) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (4.2.5) |
| Rails | CVE-2014-0130 | A globbing route's action rendered implicitly climbs out of `app/views` | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (4.0.4) |
| Rails | CVE-2023-22795 | ReDoS in `If-None-Match` | `inject.redos` | `inject.redos`, intrusive | Generic, validated (7.0.4) |
| Rack | CVE-2024-25126 | ReDoS in a form's `Content-Type` (a run of spaces, then a character and `;`) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (3.0.9) |
| Rack | CVE-2023-27539 | ReDoS in `Accept-Encoding` (Rack::Deflater) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (2.2.6.3) |
| Rack | CVE-2022-44570 | ReDoS in a static file's `Range` (a run of digits, then `x-`) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (2.2.6) |
| Rack | CVE-2024-26146 | ReDoS in `Forwarded` (`for=a`, a run of spaces, then `x;`), read for any absolute URL | `inject.redos` | `inject.redos`, intrusive | Generic, validated (3.0.9) |
| Rack | CVE-2024-26141 | `Rack::Files` answers each of many overlapping byte ranges with the file | `http.range.amplified` | `http.range-amplification`, safe | Generic, validated (2.2.8) |
| Python (http.cookies) | CVE-2024-7592 | ReDoS in the Cookie header (a quoted value of escaped backslashes): Bottle, CherryPy | `inject.redos` | `inject.redos`, intrusive | Generic, validated (Python 3.12.5, Bottle) |
| Tornado | CVE-2024-52804 | The same, in its own cookie parsing | `inject.redos` | `inject.redos`, intrusive | Generic, validated (6.4.1) |
| Rails | CVE-2023-22792 | ReDoS in a cookie's `domain: :all` over the host X-Forwarded-Host sets (a run of letters, then `..`) | `inject.redos` | `inject.redos`, dangerous | Generic, validated (7.0.4) |
| Rails | CVE-2024-26142 | ReDoS in `Accept` (a media type, a run of spaces, then `x;`; answered 406) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (7.1.3) |
| Rails | CVE-2024-47887 | ReDoS in token authentication (`Authorization: Token a`, a run of spaces, then `x,`) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (7.1.4) |
| Rails | CVE-2024-41128 | ReDoS in the logged query string's filtering (letters without an `=`, then `&=x`; Puma caps it near 10 KB) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (7.1.4) |
| Sinatra | CVE-2024-21510 | A redirect's URL built from `X-Forwarded-Host` (4.1.0's fix only with `permitted_hosts` in production) | `http.host-header.reflected` | `http.host-header`, safe | Generic, validated (4.0.0) |
| Flask-CORS | CVE-2024-6221 | Private network access allowed to any origin by default (until 5.0.0; 4.0.2 made it an option) | `http.cors.private-network` | `http.cors`, safe | Generic, validated (4.0.1) |
| Ruby | CVE-2017-17405 | Net::FTP's `getbinaryfile` opens a local file name starting with `\|` as a command (a delay; the lookup with `--oob`) | `inject.cmdi` | `inject.cmdi`, intrusive (safe with `--oob`) | Generic, validated (2.4.1) |
| Express | CVE-2017-16119 | ReDoS in `If-None-Match` (fresh) | `inject.redos` | `inject.redos`, intrusive | Generic, validated (4.15.4) |
| EJS | CVE-2022-29078 | `settings[view options][outputFunctionName]` from the query string compiled into the page (a printed product) | `inject.ssti` | `inject.ssti`, safe | Generic, validated (3.1.6) |
| Pug | CVE-2021-21353 | `pretty` from the query string compiled into the page where a mixin is called (a printed product) | `inject.ssti` | `inject.ssti`, safe | Generic, validated (3.0.0 with pug-code-gen 3.0.1) |
| python-multipart | CVE-2024-24762 | ReDoS in `Content-Type` | `inject.redos` | `inject.redos`, intrusive | Generic, validated (0.0.6) |
| lodash | CVE-2018-3721 | Server-side prototype pollution through `merge` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.17.4) |
| deep-extend | CVE-2018-3750 | Server-side prototype pollution through its merge | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.5.0) |
| hoek | CVE-2018-3728 | The same, through `merge` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.2.0) |
| merge | CVE-2018-16469 | The same, through `merge.recursive` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.2.0) |
| extend | CVE-2018-16492 | The same, through a deep `extend(true, ...)` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.0.1) |
| merge-deep | CVE-2018-3722 | The same (it skips nulls, so the scan can't undo it, and says so) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.0.0) |
| assign-deep | CVE-2018-3720 | The same | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.4.6) |
| just-extend | CVE-2018-16489 | Server-side prototype pollution through a deep `extend(true, ...)` (4.0.0, the advisories' fix, still polluted; 4.0.2 not) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.0.0) |
| node.extend | CVE-2018-16491 | The same | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (2.0.0) |
| defaults-deep | CVE-2018-3723 | The same, through `defaultsDeep` (not undone: it sets only missing values, and the scan says so) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.2.3) |
| merge-options | CVE-2018-3752 | The same | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.0.0) |
| lodash.merge, lodash.mergewith | CVE-2018-16487 | Server-side prototype pollution through the standalone packages' merge | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.6.0) |
| lodash.defaultsdeep | CVE-2019-10744 | The same, `defaultsDeep` (through `__proto__`; not undone, and the scan says so) | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.6.0) |
| deap | CVE-2018-3749 | The same | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.0.0) |
| extend2 | CVE-2021-23568 | The same, a deep `extend(true, ...)` | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.0.0) |
| deeply | CVE-2019-10750 | The same | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (2.0.3) |
| nested-object-assign | CVE-2021-23329 | The same | | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.0.3) |
| dot-prop | CVE-2020-8116 | Server-side prototype pollution through a setter by path (`"__proto__.x"` from the request) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (5.1.0) |
| set-value | CVE-2019-10747 | The same | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.0.0) |
| set-value | CVE-2021-23440 | The same past its fix, through a path of arrays (`[["__proto__"], "x"]`) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.0.1, 4.0.0) |
| object-path | CVE-2020-15256 | The same, its `withInheritedProps` instance | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.11.4) |
| object-path | CVE-2021-23434 | The same past its fix, through a path of arrays | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.11.5) |
| dset | CVE-2024-21529 | The same, through a path of arrays | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.1.3) |
| lodash | CVE-2020-8203 | The same through `_.set` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.17.15) |
| mpath | CVE-2018-16490 | Server-side prototype pollution through a setter by path (`constructor.prototype`) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.5.0) |
| mpath | CVE-2021-23438 | The same past its fix, through a path of arrays | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.5.1, 0.8.3) |
| property-expr | CVE-2020-7707 | The same, its `setter(path)` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (2.0.2) |
| convict | CVE-2023-0163 | The same, `config.set` through `constructor.prototype` (6.2.3's bypass; 6.2.2 has it too) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (6.2.3) |
| undefsafe | CVE-2019-10795 | The same, `undefsafe(obj, path, value)` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (2.0.2) |
| jsonpointer | CVE-2021-23807 | The same through a JSON Pointer given as an array from the root (`["", ["__proto__"], ...]`) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (4.1.0) |
| json-pointer | CVE-2021-23820 | The same through a pointer path of arrays | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (0.6.1) |
| fast-json-patch | CVE-2021-4279 | A JSON Patch `add` at `/constructor/prototype/...` (`/__proto__/` refused) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (3.1.0) |
| flat | CVE-2020-36632 | A body of dotted keys made nested by `unflatten` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (5.0.0) |
| dot-object | CVE-2019-10793 | The same, `dot.object`, through a key `__proto__.exposedHeaders` | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (2.1.2) |
| express-fileupload | CVE-2020-7699 | Server-side prototype pollution through a multipart field's nested name (`parseNested`; 1.1.8 through `constructor.prototype`) | `inject.prototype-pollution.server` | `inject.prototype-pollution-server`, dangerous | Generic, validated (1.1.8) |
| systeminformation | CVE-2021-21315 | `services()`' name, sent as an array, passes its sanitizing whole into a shell command (time-based) | `inject.cmdi` | `inject.cmdi`, intrusive | Generic, validated (5.3.0) |
| node-serialize | CVE-2017-5941 | `unserialize` runs a function in the object (a sum the page shows) | `inject.deserialization` | `inject.deserialization`, safe | Generic, validated (0.0.4) |
| Node.js | CVE-2016-2216 | Header values' characters cut to bytes after checking, so U+560D U+560A end the header | `inject.crlf` | `inject.crlf`, safe | Generic, validated (4.2.6) |
| Puma | CVE-2020-5247 | A bare CR in a header value written as given (read from the raw header block) | `inject.crlf` | `inject.crlf`, safe (firm) | Generic, validated (4.3.1) |
| Gunicorn | CVE-2018-1000164 | CR LF in a header value written as given | `inject.crlf` | `inject.crlf`, safe | Generic, validated (19.4.5) |
| uvicorn | CVE-2020-7695 | CR LF in a header value written as given | `inject.crlf` | `inject.crlf`, safe | Generic, validated (0.11.6) |
| WEBrick (Ruby) | CVE-2017-17742 | CR LF in a header value written as given (Ruby 2.4.4's fix still passes a bare LF) | `inject.crlf` | `inject.crlf`, safe | Generic, validated (Ruby 2.4.3) |
| Python | CVE-2016-1000110 | httpoxy | `http.httpoxy` | `http.httpoxy`, safe | Weakness |
| Go | CVE-2016-5386 | httpoxy | `http.httpoxy` | `http.httpoxy`, safe | Weakness |

### React, Next.js, and Vite

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Next.js | CVE-2025-29927 | Middleware bypass (`x-middleware-subrequest`) | `app.nextjs.cve-2025-29927` | `apps.nextjs-middleware`, safe | Probe, validated (15.2.2) |
| React (and Next.js) | CVE-2025-55182, CVE-2025-66478 | React2Shell: Server Components code execution | `app.react.cve-2025-55182` | `apps.react2shell`, safe | Probe |
| React | CVE-2025-55183 | Server Functions source exposure | `app.react.cve-2025-55183` | `apps.react-source`, safe | Probe |
| React | CVE-2026-126187 | Server Components typed array misframing | `app.react.cve-2026-126187` | `apps.react-rsc-transport`, safe | Probe |
| Vite | CVE-2026-140097 | Dev server code injection | `app.vite.cve-2026-140097` | `apps.vite-external`, safe | Probe |
| Vite | CVE-2026-39363 | Dev server file read over its WebSocket | `app.vite.cve-2026-39363` | `apps.vite-files`, safe | Probe |
| Vite | CVE-2026-39364 | `server.fs.deny` bypass | `app.vite.cve-2026-39364` | `apps.vite-files`, safe | Probe |
| Vite | CVE-2025-30208 | `/@fs/` files outside the project served with `?raw??` (reads /etc/passwd) | `app.vite.cve-2025-30208` | `apps.vite-files`, safe | Probe, validated (6.2.2) |
| Vite | CVE-2025-32395 | `/@fs/` check skipped for a `#` in the path (reads /etc/passwd) | `app.vite.cve-2025-32395` | `apps.vite-files`, safe | Probe, validated (6.2.2, 6.2.3, 6.2.5) |
| Vite | CVE-2025-31125 | `/@fs/` files outside the project served as base64 with `?import&?inline=1.wasm?init` | `app.vite.cve-2025-31125` | `apps.vite-files`, safe | Probe, validated (6.2.2, 6.2.3) |
| Vite | CVE-2025-31486 | The same through `/etc/passwd?.svg?.wasm?init` | `app.vite.cve-2025-31486` | `apps.vite-files`, safe | Probe, validated (6.2.2 to 6.2.4) |
| Vite | CVE-2023-34092 | `server.fs.deny` bypass with a double slash | `app.vite.cve-2023-34092` | `apps.vite-files`, safe | Probe |
| Vite RSC plugin | CVE-2025-67489 | Server function import | `app.vite.cve-2025-67489` | `apps.vite-rsc`, safe | Probe |

### .NET

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Telerik UI for ASP.NET AJAX | CVE-2017-11317, CVE-2017-11357, CVE-2019-18935 | The RadAsyncUpload handler these attack, enabled | `app.telerik.async-upload` | `apps.telerik`, safe | Probe (exposure) |

### Bash

| CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|
| CVE-2014-6271, CVE-2014-6278 | Shellshock in a CGI script | `app.bash.shellshock` | `apps.shellshock`, safe | Probe |

## Applications

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| Adminer | CVE-2021-21311 | The Elasticsearch driver's sign-in error shows what it fetched (example.com's 404 page) | `app.adminer.cve-2021-21311` | `apps.adminer-ssrf`, safe | Probe, validated (4.7.8) |
| Dolibarr | CVE-2018-19799 | The export wizard writes `datatoexport` into its tab's link | `inject.xss.reflected` | `inject.xss`, safe | Generic, validated (7.0.5, `test/labs/dolibarr`) |
| Dolibarr | CVE-2019-19212 | A supplier price's `qty`, in the form shown again | `inject.xss.reflected` | `inject.xss`, intrusive (a form) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2020-13828 | A product's `label` and `customcode`, a company's `name_alias`, and a member's `societe` | `inject.xss.reflected` | `inject.xss`, intrusive (forms) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2018-19994 | A new product's `desiredstock` goes into its INSERT | `inject.sqli` | `inject.sqli`, intrusive (a form) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2018-19998 | A user's `employee` goes into its UPDATE | `inject.sqli` | `inject.sqli`, intrusive (a form that makes users: `--destructive`) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2019-25710 | A dictionary's `rowid`, in the link that turns an entry on or off | `inject.sqli` | `inject.sqli`, safe (`--destructive`) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2021-36625 | A company's `country_id` | `inject.sqli` | `inject.sqli`, intrusive (a form) | Generic, validated (7.0.5) |
| Dolibarr | CVE-2024-5314 | A dictionary's `sortfield` and `sortorder` | `inject.sqli` | `inject.sqli`, safe | Generic, validated (7.0.5) |
| Dolibarr | CVE-2024-5315 | The order list's `viewstatut`, by the values other links give it | `inject.sqli` | `inject.sqli`, safe | Generic, validated (7.0.5) |
| OpenEMR | CVE-2018-15147 | The forms administration's `id` | `inject.sqli` | `inject.sqli`, safe (`--destructive`) | Generic, validated (5.0.1 patch 6, `test/labs/openemr`) |
| OpenEMR | CVE-2019-16404 | The eye exam script's `providerID` | `inject.sqli` | `inject.sqli`, safe | Generic, validated (5.0.1 patch 6) |
| OpenEMR | CVE-2019-3963 | A document's page writes `patient_id` into its script (`controller.php?document&view`) | `inject.xss.reflected` | `inject.xss`, safe | Generic, validated (5.0.1 patch 6) |
| OpenEMR | CVE-2020-29140 | The immunization report's `form_code`, sent as its Refresh link does | `inject.sqli` | `inject.sqli`, intrusive (a form) | Generic, validated (5.0.1 patch 6) |
| OpenEMR | CVE-2020-29143 | The non-reported issues report's `form_code`, a list that is empty until codes are set up | `inject.sqli` | `inject.sqli`, intrusive (a form) | Generic, validated (5.0.1 patch 6) |
| Gradio | CVE-2024-1561 | `component_server` copies any file into the cache (reads /etc/passwd) | `app.gradio.cve-2024-1561` | `apps.gradio-files`, safe | Probe, validated (4.10.0, 4.12.0) |
| Gradio | CVE-2023-51449 | `/file=` climbs out of an upload's directory (reads /etc/passwd) | `app.gradio.cve-2023-51449` | `apps.gradio-files`, safe | Probe, validated (4.10.0) |
| Gradio | CVE-2024-1728 | A file input (File, UploadButton) takes `/etc/passwd` as its upload and copies it into the cache (the app's first such event, through the queue) | `app.gradio.cve-2024-1728` | `apps.gradio-files`, safe | Probe, validated (4.19.1) |
| InfluxDB | CVE-2019-20933 | A JWT signed with an empty secret passes (SHOW DATABASES) | `app.influxdb.cve-2019-20933` | `apps.influxdb`, safe | Probe, validated (1.6.6) |
| Webmin | CVE-2019-15107 | The `password_change.cgi` backdoor runs `old=` (echoes a marker and a product) | `app.webmin.cve-2019-15107` | `apps.webmin`, safe | Probe, validated (1.910) |
| Webmin | CVE-2019-15107 | The same backdoor, in `password_change.cgi`'s form (an unknown user) | `inject.cmdi` | `inject.cmdi`, intrusive (a form) | Generic, validated (1.910) |
| ownCloud | CVE-2023-49103 | graphapi's `phpinfo()` page through `/.css` (only variable names kept) | `app.owncloud.cve-2023-49103` | `apps.owncloud-graphapi`, safe | Probe, validated (10.12.1) |
| ownCloud | CVE-2023-49105 | WebDAV pre-signed URLs verified against an empty signing key (PROPFIND for admin's files) | `app.owncloud.cve-2023-49105` | `apps.owncloud-signed-url`, safe | Probe, validated (10.12.1) |
| Langflow | CVE-2025-3248 | `/api/v1/validate/code` runs decorators (an exception holding a computed product) | `app.langflow.cve-2025-3248` | `apps.langflow`, safe | Probe, validated (1.2.0) |
| Langflow | CVE-2026-33017 | The public flow build runs a posted component's code (an exception holding a computed product; a flow made through auto_login, deleted after) | `app.langflow.cve-2026-33017` | `apps.langflow`, intrusive | Probe, validated (1.8.1) |
| Langflow | CVE-2026-0770 | `validate/code` runs code for the token auto-login hands anyone (an exception holding a computed product); 1.9.0 still does, with auto-login on | `app.langflow.cve-2026-0770` | `apps.langflow`, safe | Probe, validated (1.8.1, 1.9.0) |
| IBM Langflow OSS | CVE-2026-9198 | IBM's CVE for the same: code validation run for an auto-login token, anyone's (1.0.0 to 1.10.0) | `app.langflow.cve-2026-0770` | `apps.langflow`, safe | Probe, validated (1.8.1, 1.9.0) |
| LiteLLM | CVE-2026-42208 | A key that isn't an sk- key goes into the key lookup's SQL (`pg_sleep`, time-based; nothing read) | `app.litellm.cve-2026-42208` | `apps.litellm`, safe | Probe, validated (1.83.6) |
| LiteLLM | CVE-2026-59822 | The MCP endpoint answers an initialize with a key that doesn't exist | `app.litellm.cve-2026-59822` | `apps.litellm`, safe | Probe, validated (1.83.3, 1.83.7) |
| LiteLLM | CVE-2026-42271 | The MCP stdio test runs a configuration's command, its key taken away by Starlette's BadHost (`sleep`, time-based) | `app.litellm.cve-2026-42271` | `apps.litellm`, safe | Probe, validated (1.83.3) |
| GPUStack | CVE-2026-102895 | `X-GPUStack-Real-IP: 127.0.0.1` makes a request the administrator (`/v2/users/me` read) | `app.gpustack.cve-2026-102895` | `apps.gpustack`, safe | Probe, validated (2.1.1) |
| Rejetto HFS 3 | CVE-2026-61500 | Session cookies signed with a key from `Math.random`, whose outputs the login discloses (firm: the release from the Server header) | `app.hfs.cve-2026-61500` | `apps.hfs`, safe (firm) | Probe, validated (3.2.0) |
| Starlette | CVE-2026-48710 | BadHost: a path in the Host header becomes `request.url`'s, past middleware that lets public paths through | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (1.0.0) |
| Kestra | CVE-2026-49869 | Paths ending in `/configs` skip authentication (the flow API answers a random namespace's flow without credentials; nothing created) | `app.kestra.cve-2026-49869` | `apps.kestra`, safe | Probe, validated (1.3.20) |
| Metabase | CVE-2026-72898 | A password reset takes a `user-id` key that reaches the user lookup's SQL (the key taken where fixed releases refuse it; no SQL sent) | `app.metabase.cve-2026-72898` | `apps.metabase-reset`, safe (firm) | Probe, validated (0.62.7) |
| marimo | CVE-2026-39987 | `/terminal/ws` opens a shell without the token (its prompt read; nothing typed) | `app.marimo.cve-2026-39987` | `apps.marimo`, safe | Probe, validated (0.22.5) |
| MONAI Label | CVE-2026-133968 | The datastore keeps an upload's name as given, `../` included (a marker that climbs back into the datastore; deleted) | `app.monai-label.cve-2026-133968` | `apps.monai-label`, intrusive | Probe, validated (0.8.5) |
| Langflow | CVE-2025-34291 | Any origin allowed with credentials (a credentialed `*`, the origin reflected to a request with a cookie): any site reads `/api/v1/refresh`'s tokens, the refresh cookie being `SameSite=None` | `http.cors.origin-reflected` (naming the CVE on Langflow) | `http.cors`, safe | Generic, validated (1.6.9; the defaults are unchanged through 1.8.1, the releases called fixed, so they report it too) |
| Rocket.Chat | CVE-2021-22911 | `getPasswordPolicy` takes a MongoDB `$regex` as the reset token (no type error; no token read) | `app.rocketchat.cve-2021-22911` | `apps.rocketchat`, safe (firm) | Probe, validated (3.12.1) |
| ImageMagick | CVE-2022-44268 | A PNG's `profile` text chunk names `/etc/passwd`; the resized copy holds it as hex | `http.upload.image-file-read` | `http.upload`, intrusive | Generic, validated (7.1.0-49) |
| ImageMagick | CVE-2016-3714 | ImageTragick: an MVG's fill URL closes the delegate's quote (`sleep`, time-based) | `http.upload.image-command` | `http.upload`, intrusive | Generic, validated (6.9.2-10) |
| ImageMagick | CVE-2016-3718 | An MVG's `url:` fill is fetched (the out-of-band host looked up) | `http.upload.image-fetch` | `http.upload`, intrusive (`--oob`) | Generic, validated (6.9.2-10) |
| Ghostscript | CVE-2018-16509 | Restoring after an error leaves `-dSAFER` off: `%pipe%` runs `sleep` (an upload the image processor hands on) | `http.upload.image-command` | `http.upload`, intrusive | Generic, validated (9.23) |
| Ghostscript | CVE-2018-19475 | A failed restore leaves `LockSafetyParams` off (likewise) | `http.upload.image-command` | `http.upload`, intrusive | Generic, validated (9.23, 9.25) |
| Ghostscript | CVE-2019-6116 | `.forceput` through `.actual_pdfpaintproc` (likewise) | `http.upload.image-command` | `http.upload`, intrusive | Generic, validated (9.23, 9.26) |
| Spring Data Commons | CVE-2018-1273 | A form field named with a SpEL index (`username[…sleep(n)]`) delays the answer | `inject.el` | `inject.ssti`, intrusive | Generic, validated (2.0.5) |
| Spring Data REST | CVE-2017-8046 | A JSON Patch `test` operation's path runs as SpEL (`sleep`, time-based; nothing written) | `app.spring-data-rest.cve-2017-8046` | `apps.spring-data-rest`, intrusive | Probe, validated (2.6.6) |
| mini_httpd | CVE-2018-18778 | An empty Host header makes the path absolute (`/etc/passwd`) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (1.29) |
| Nostromo nhttpd | CVE-2019-16278 | `/.%0d./`: the check for `/../` runs before the `\r`s are dropped (`/etc/passwd`) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (1.9.6) |
| GoAhead | CVE-2017-17562 | Request parameters become a CGI program's environment (`?LD_DEBUG=help` answers the loader's help) | `http.cgi-env` | `http.cgi-env`, safe | Generic, validated (3.6.4) |
| Ray | CVE-2023-6019 | The dashboard's CPU profiler puts `format` in a shell command (its endpoint from the product catalog) | `inject.cmdi` | `inject.cmdi`, safe | Generic, validated (2.6.3) |
| Ray | CVE-2023-6020 | The dashboard's `/static/` follows `../` (aiohttp's `follow_symlinks`) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.6.3) |
| Ray | CVE-2023-6021 | The log API reads `../../etc/passwd` (the node named from the cluster summary) | `app.ray.cve-2023-6021` | `apps.ray`, safe | Probe, validated (2.6.3) |
| Ray | CVE-2023-48022 | The Jobs API lists the cluster's jobs without credentials (the same API runs code; no release restricts it) | `app.ray.cve-2023-48022` | `apps.ray`, safe | Probe, validated (2.6.3, 2.8.1) |
| Ollama | CVE-2024-39719 | `/api/create`'s errors tell an existing file (`/etc/passwd`) from a missing one | `app.ollama.cve-2024-39719` | `apps.ollama`, safe | Probe, validated (0.5.4) |
| GoCD | CVE-2021-43287 | The business continuity add-on's plugin download joins `pluginName` with `../` (its endpoint from the product catalog) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (21.2.0) |
| H2O-3 | CVE-2024-5550 | Typeahead lists the server's files by path (`/etc/passwd` for `/etc/pass`) | `app.h2o.cve-2024-5550` | `apps.h2o`, safe | Probe, validated (3.40.0.4, 3.46.0.7) |
| H2O-3 | CVE-2023-6038 | `ImportFiles` imports `/etc/passwd` and the parse setup returns its lines (the frame deleted after) | `app.h2o.cve-2023-6038` | `apps.h2o`, safe | Probe, validated (3.40.0.4) |
| WSO2 (API Manager, Identity Server) | CVE-2022-29464 | `/fileupload/toolsAny` writes where the field name leads: a marker served back from `authenticationendpoint` | `app.wso2.cve-2022-29464` | `apps.wso2`, intrusive (the marker file stays) | Probe, validated (Identity Server 5.11.0) |
| GitLab | CVE-2021-22205 | An image uploaded without signing in goes to ExifTool, which runs a DjVu annotation's Perl (`sleep`, time-based) | `app.gitlab.cve-2021-22205` | `apps.gitlab`, safe | Probe, validated (13.10.2) |
| GitLab | CVE-2026-85706 | The Files API written `/repository/%66iles/` opens `file.path` before any login (an existing and a missing path told apart; nothing read back) | `app.gitlab.cve-2026-85706` | `apps.gitlab`, safe | Probe, validated (19.3.1) |
| GitLab | CVE-2021-39935 | The CI Lint API answers without credentials (firm); its remote include looks up the out-of-band host (certain, `--oob`) | `app.gitlab.cve-2021-39935` | `apps.gitlab-ci-lint`, safe | Probe, validated (13.10.2) |
| Zabbix | CVE-2022-23131 | With SAML on, a forged session cookie's `saml_data` signs in as Admin (signed out at once) | `app.zabbix.cve-2022-23131` | `apps.zabbix-saml`, intrusive | Probe, validated (5.4.8) |
| GitList | CVE-2018-1000533 | The search query becomes git grep's `--open-files-in-pager` (`sleep`, time-based) | `app.gitlist.cve-2018-1000533` | `apps.gitlist`, safe | Probe, validated (0.6.0) |
| Apache CouchDB | CVE-2017-12635 | A sign-up with two `roles` keys keeps the first (a harmless role of yawast's, in the session; the user deleted) | `app.couchdb.cve-2017-12635` | `apps.couchdb`, intrusive | Probe, validated (2.1.0) |
| NextChat | CVE-2023-49785 | `/api/cors/` fetches any URL (NextChat's own `/api/config` at localhost) | `app.nextchat.cve-2023-49785` | `apps.nextchat`, safe | Probe, validated (2.11.2) |
| LobeChat | CVE-2024-32964 | `/api/proxy` fetches the site's own robots.txt at localhost | `app.lobechat.cve-2024-32964` | `apps.lobechat`, safe | Probe, validated (0.150.5) |
| LobeChat | CVE-2024-47066 | The fix refuses localhost but not `0.0.0.0` | `app.lobechat.cve-2024-47066` | `apps.lobechat`, safe | Probe, validated (0.150.6, 1.19.12) |
| Gotenberg | CVE-2026-40281 | A PDF metadata value's newline adds an ExifTool argument, whose `${PDFVersion;…}` Perl multiplies two numbers | `app.gotenberg.cve-2026-40281` | `apps.gotenberg`, safe | Probe, validated (8.30.1) |
| OpenTSDB | CVE-2020-35476 | A graph's `yrange` reaches gnuplot's `system()` (`sleep`, time-based) | `app.opentsdb.cve-2020-35476` | `apps.opentsdb`, safe (intrusive stores a data point where no metric exists) | Probe, validated (2.4.0) |
| OpenTSDB | CVE-2023-25826 | A graph's `key` ends its line and starts gnuplot's `system` command (`sleep`, time-based) | `app.opentsdb.cve-2023-25826` | `apps.opentsdb`, safe (likewise) | Probe, validated (2.4.0, 2.4.1) |
| ntopng | CVE-2021-28073 | A Lua page asked as `.css`, padded with `./` until the 255-byte path limit cuts the `.css`, answers without the login | `app.ntopng.cve-2021-28073` | `apps.ntopng`, safe | Probe, validated (4.2) |
| Apache CXF | CVE-2022-46364 | An XOP include of `/etc/passwd` in a SOAP request sent as MTOM is fetched (answered base64-encoded; the operation from the WSDL) | `inject.xxe` | `inject.xxe`, intrusive (a SOAP POST) | Generic, validated (3.5.4) |
| Streamlit | CVE-2022-35918 | A custom component's directory climbs out with `../` (the component's frame, seen in the render) | `http.static-traversal` | `http.static-traversal` with `discovery.render`, safe | Generic, validated (1.11.0) |
| Node-RED Dashboard | CVE-2021-3223 | `/ui_base/` decodes `..%2f` after choosing the file (its directory from the product catalog) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (2.26.1) |
| Jellyfin | CVE-2021-29490 | `/Images/Remote` fetches any URL and answers with it (the endpoint from the product catalog; its own page fetched) | `inject.ssrf` | `inject.ssrf`, safe | Generic, validated (10.7.2) |
| GLPI | CVE-2022-35914 | The bundled htmLawed test page calls the hook it's given (`sprintf` formats the text) | `app.glpi.cve-2022-35914` | `apps.glpi`, safe | Probe, validated (10.0.2) |
| Casdoor | CVE-2022-24124 | The organization list's `field` (a column's name) reaches SQL (the endpoint from the product catalog; error-based) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (1.13.0) |
| Cockpit CMS | CVE-2020-35847, CVE-2020-35846 | The password reset's `user` reaches MongoLite's `$func` (`var_dump` prints a user) | `app.cockpit.cve-2020-35847` | `apps.cockpit`, safe | Probe, validated (0.11.0) |
| SonarQube | CVE-2020-27986 | `/api/settings/values` listed without credentials (the credential settings named) | `app.sonarqube.cve-2020-27986` | `apps.sonarqube`, safe | Probe, validated (8.4.2) |
| Icinga Web 2 | CVE-2022-24716 | The library route serves `/etc/passwd` (`lib/icinga/icinga-php-thirdparty/etc/passwd`) | `app.icingaweb2.cve-2022-24716` | `apps.icingaweb2`, safe | Probe, validated (2.9.5) |
| Gitblit | CVE-2022-31268 | `/<directory>//../WEB-INF/web.xml` serves the deployment descriptor | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (1.9.3) |
| MLflow | CVE-2023-2780, CVE-2023-1177 | A model version whose source is `file://localhost/etc/` serves its files (CVE-2023-1177 named from the release, before 2.2.1) | `app.mlflow.cve-2023-2780` | `apps.mlflow`, intrusive (a model registered and deleted) | Probe, validated (2.2.0) |
| MLflow | CVE-2023-2356 | The same, with the source `//etc/` | `app.mlflow.cve-2023-2356` | `apps.mlflow`, intrusive | Probe, validated (2.2.0, 2.3.0) |
| kafka-ui | CVE-2023-52251 | The message search runs a Groovy filter (a computed product, right and wrong) | `app.kafka-ui.cve-2023-52251` | `apps.kafka-ui`, safe | Probe, validated (0.7.1) |
| Salt (REST API) | CVE-2020-25592, CVE-2020-16846 | `/run`'s SSH client takes any token (a made-up token past authentication, a malformed one refused); its `ssh_priv` reaches a shell | `app.salt.cve-2020-25592` | `apps.salt-api`, safe | Probe, validated (3002) |
| Apache APISIX Dashboard | CVE-2021-45232 | The configuration export skips authentication (only section names kept) | `app.apisix-dashboard.cve-2021-45232` | `apps.apisix-dashboard`, safe | Probe, validated (2.9.0) |
| Sonatype Nexus Repository | CVE-2024-4956 | Path traversal through encoded slashes (reads /etc/passwd) | `app.nexus.cve-2024-4956` | `apps.nexus-traversal`, safe | Probe, validated (3.68.0) |
| Sonatype Nexus Repository | CVE-2024-4956 | The same, encoded slashes first | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (3.68.0) |
| Sonatype Nexus Repository | CVE-2019-7238 | The content selector preview runs JEXL without credentials (assets follow an expression reaching `java.lang.Thread`) | `app.nexus.cve-2019-7238` | `apps.nexus-jexl`, safe | Probe, validated (3.14.0) |
| Atlassian Bitbucket | CVE-2022-36804 | A public repository's archive, its prefix adding `--exec=sleep n #` to git archive through NUL bytes, timed | `app.bitbucket.cve-2022-36804` | `apps.bitbucket`, safe | Probe, validated (8.0.2, 8.0.3) |
| Atlassian Bitbucket | CVE-2026-21589 | WEB-INF/urlrewrite.xml served through a web resource's download path (`..::` ×5) | `app.bitbucket.cve-2026-21589` | `apps.bitbucket`, safe | Probe, validated (8.0.2, 8.0.3, 9.4.28) |
| Atlassian Confluence | CVE-2026-21589 | WEB-INF/web.xml served through a web resource's download path (`..::` ×8) | `app.confluence.cve-2026-21589` | `apps.confluence`, safe | Probe, validated (8.5.3, 8.5.4, 9.2.26; VulnCheck's 8.5.0 refuses the path, unexplained) |
| Atlassian Confluence | CVE-2021-26085 | WEB-INF/web.xml served through `/s/<x>/_/;/`, where asked directly it's refused | `app.confluence.cve-2021-26085` | `apps.confluence`, safe | Probe, validated (7.4.9, 7.4.18) |
| Atlassian Confluence | CVE-2023-22527 | text-inline.vm's OGNL, in its label, sets a response header to a product the check chose | `app.confluence.cve-2023-22527` | `apps.confluence`, safe | Probe, validated (8.5.0, 8.5.3, 8.5.4) |
| Atlassian Confluence | CVE-2023-22515 | The version in its pages' meta tag (the proof creates an administrator) | `app.confluence.cve-2023-22515` | `apps.confluence`, safe | Version, validated (8.5.0, 8.5.3, 8.5.4) |
| Atlassian Confluence | CVE-2023-22518 | The same version (the proof replaces the site with a backup) | `app.confluence.cve-2023-22518` | `apps.confluence`, safe | Version, validated (8.5.0, 8.5.3, 8.5.4) |
| Atlassian Confluence | CVE-2022-26134 | The same version, before each 7.x line's fix | `app.confluence.cve-2022-26134` | `apps.confluence`, safe | Version, validated (7.4.9, 7.4.18) |
| Atlassian Confluence | CVE-2021-26084 | The same version | `app.confluence.cve-2021-26084` | `apps.confluence`, safe | Version, validated (7.4.9, 7.4.18) |
| Atlassian Confluence | CVE-2019-3396 | The same version | `app.confluence.cve-2019-3396` | `apps.confluence`, safe | Version (unit tests; no 6.x lab yet) |
| Atlassian Jira | CVE-2026-21589 | WEB-INF/web.xml served through a web resource's download path, `::` for `/` (`..::` ×5) | `app.jira.cve-2026-21589` | `apps.jira`, safe | Probe, validated (8.1.0, 8.5.14, 10.3.26) |
| Atlassian Jira | CVE-2021-26086 | WEB-INF/web.xml served through `/s/<x>/_/;/`, where asked directly it's refused | `app.jira.cve-2021-26086` | `apps.jira`, safe | Probe, validated (8.1.0, 8.5.14, 10.3.26) |
| Atlassian Jira | CVE-2019-11581 | An affected version serving the Contact Administrators form (off by default; the template goes into the mail it sends) | `app.jira.cve-2019-11581` | `apps.jira`, safe | Version, validated (8.1.0 with the form on, 8.5.14, 10.3.26) |
| CrushFTP | CVE-2025-31161 | An AWS4 Authorization header naming crushadmin makes a random cookie its session (at `--level intrusive`, signed out after); otherwise the web build's date | `app.crushftp.cve-2025-31161` | `apps.crushftp`, intrusive (safe: version) | Probe, validated (11.3.0, 11.3.3, 11.5.5) |
| CrushFTP | CVE-2025-54309 | The web build's date, before July 2025 (the proof is a race) | `app.crushftp.cve-2025-54309` | `apps.crushftp`, safe | Version, validated (11.3.0, 11.3.3, 11.5.5) |
| Fortinet FortiWeb | CVE-2025-64446 | cgi-bin/fwbcgi answers through the REST API's path and `../`, past its authentication (no CGIINFO sent) | `app.fortiweb.cve-2025-64446` | `apps.fortiweb`, safe | Probe, validated (7.6.3; no fixed image) |
| Fortra GoAnywhere MFT | CVE-2025-10035 | The version in its pages' titles, before 7.8.4 (7.6.3 on the long-term line); the proof is the attack | `app.goanywhere.cve-2025-10035` | `apps.goanywhere`, safe | Version, validated (7.8.0; no fixed image) |
| Fortra GoAnywhere MFT | CVE-2023-0669 | The same version, before 7.1.2 | `app.goanywhere.cve-2023-0669` | `apps.goanywhere`, safe | Version (7.8.0 not reported, as fixed; no affected image) |
| Ivanti Virtual Traffic Manager | CVE-2024-7593 | The admin wizard's local users page (its create-user form) served without a session with `error=1` | `app.ivanti-vtm.cve-2024-7593` | `apps.ivanti-vtm`, safe | Probe, validated (22.7R1; no fixed image) |
| JFrog Artifactory | CVE-2026-42018 | Access's AWS token exchange, refused at its bare path, issues the anonymous user's token with a trailing slash | `app.artifactory.cve-2026-42018` | `apps.artifactory`, safe | Probe, validated (7.133.10, 7.133.27, 7.133.29) |
| JFrog Artifactory | CVE-2026-42016 | Token scope not checked: the version, read with that anonymous token, before 7.133.11 (the proof mints an administrator's token) | `app.artifactory.cve-2026-42016` | `apps.artifactory`, safe | Version, validated (7.133.10, 7.133.27) |
| JFrog Artifactory | CVE-2026-82329 | The registry join's administrator token: the version, read the same way, per line (joining registers a service); missed where CVE-2026-42018 is fixed | `app.artifactory.cve-2026-82329` | `apps.artifactory`, safe | Version, validated (7.133.10, 7.133.27, 7.133.29) |
| JetBrains TeamCity | CVE-2026-63077 | XStream in agent polling: the version the login page shows, before 2025.11.7 and 2026.1.3 (the proof is the attack) | `app.teamcity.cve-2026-63077` | `apps.teamcity`, safe | Version, validated (2026.1.2, 2026.1.6, 2026.1.7) |
| JetBrains TeamCity | CVE-2026-136858 | Agent registration without the token checked: the login page's version, before 2026.1.7, 2026.2.3 and 2026.3 (posing as an agent takes its builds) | `app.teamcity.cve-2026-136858` | `apps.teamcity`, safe | Version, validated (2026.1.2, 2026.1.6, 2026.1.7) |
| JetBrains TeamCity | CVE-2024-27198 | The REST API reached through a missing page's `jsp` parameter (reads the server's version) | `app.teamcity.cve-2024-27198` | `apps.teamcity`, safe | Probe, validated (2023.11.3) |
| JetBrains TeamCity | CVE-2023-42793 | A path ending in `/RPC2` skips authentication (an administrator's token path answered by the REST API, by GET) | `app.teamcity.cve-2023-42793` | `apps.teamcity`, safe | Probe, validated (2023.05.3) |
| JetBrains TeamCity | CVE-2024-27199 | Pages behind the login through `/res/../` (the diagnostics page) | `app.teamcity.cve-2024-27199` | `apps.teamcity`, safe | Probe, validated (2023.11.3) |
| JetBrains TeamCity | CVE-2024-27199 | The same, for the diagnostics page, which redirects to sign in (the scan given it) | `http.forbidden.bypass` | `http.forbidden-bypass`, safe | Generic, validated (2023.11.3) |
| Jenkins | CVE-2024-23897 | The CLI reads `@file` arguments (who-am-i names /proc/sys/kernel/ostype's line) | `app.jenkins.cve-2024-23897` | `apps.jenkins-cli`, safe | Probe, validated (2.441) |
| Jenkins (Script Security) | CVE-2019-1003029 | `checkScript` runs a checked class's constructor outside the sandbox (`Thread.sleep`, time-based) | `app.jenkins.cve-2019-1003029` | `apps.jenkins-sandbox`, safe | Probe, validated (1.48, 1.53) |
| Jenkins (Script Security) | CVE-2019-1003000 | The same check answered by GET | `app.jenkins.cve-2019-1003000` | `apps.jenkins-sandbox`, safe | Probe, validated (1.48) |
| Microsoft OMI | CVE-2021-38647 | OMIGOD: a WS-Management request without an Authorization header handled (OMI_Identify enumerated) | `app.omi.cve-2021-38647` | `apps.omi`, safe | Probe, validated (1.6.8-0) |
| Elasticsearch | CVE-2014-3120 | Dynamic MVEL scripts in searches (a computed product) | `app.elasticsearch.cve-2014-3120` | `apps.elasticsearch-scripting`, safe | Probe, validated (1.1.1) |
| Elasticsearch | CVE-2015-1427 | Groovy sandbox escaped by reflection (reads the default locale) | `app.elasticsearch.cve-2015-1427` | `apps.elasticsearch-scripting`, safe | Probe, validated (1.4.2) |
| Kibana | CVE-2019-7609 | Timelion's `props()` writes through `__proto__` (firm: an affected release whose Timelion answers; the pollution isn't tried) | `app.kibana.cve-2019-7609` | `apps.kibana-timelion`, safe (firm) | Probe, validated (6.5.4) |
| Apache APISIX | CVE-2020-13945 | The Admin API's default key lists the routes | `app.apisix.cve-2020-13945` | `apps.apisix`, safe | Probe, validated (2.11.0) |
| Apache APISIX | CVE-2022-24112 | `batch-requests` with `X-Real-IP: 127.0.0.1` passes the Admin API's address rule (lists the routes with the default key) | `app.apisix.cve-2022-24112` | `apps.apisix`, safe | Probe, validated (2.12.0) |
| Apache Unomi | CVE-2020-13942 | A condition's `script::` parameter runs as MVEL through `/context.json` (`Thread.sleep`, timed) | `app.unomi.cve-2020-13942` | `apps.unomi`, safe | Probe, validated (1.5.1) |
| Craft CMS | CVE-2023-41892 | `conditions/render` builds an object the request names (FnStream calling `phpcredits`) | `app.craftcms.cve-2023-41892` | `apps.craftcms`, safe | Probe, validated (4.4.14) |
| Craft CMS | CVE-2025-32432 | The image transform action builds the handle's behavior (FnStream calling `phpcredits`) with the login page's CSRF token | `app.craftcms.cve-2025-32432` | `apps.craftcms`, safe | Probe, validated (4.4.14, 4.4.15, 5.5.1.1) |
| Yii 2 (as Craft CMS uses it) | CVE-2024-58136 | A behavior attached by its `__class` key, past Yii's `class` check: the same request as Craft's CVE-2025-32432 (an FnStream calling `phpcredits()`) | `app.craftcms.cve-2025-32432` | `apps.craftcms`, safe | Probe, validated (Craft 4.4.14, 4.4.15, 5.5.1.1; `test/labs/craftcms`) |
| Craft CMS | CVE-2024-56145 | Options read from the query string (`register_argc_argv`): `?--templatesPath=` a missing directory under `/proc` makes the home page not found | `app.craftcms.cve-2024-56145` | `apps.craftcms`, safe (firm) | Probe, validated (5.5.1.1) |
| Metabase | CVE-2021-41277 | `/api/geojson` fetches `file:` URLs (reads /etc/passwd) | `app.metabase.cve-2021-41277` | `apps.metabase`, safe | Probe, validated (0.40.4) |
| Metabase | CVE-2021-41277 | The same, `url=file:///etc/passwd` | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (0.40.4) |
| Metabase | CVE-2023-38646 | The setup token still accepted after setup (a connection test to port 1) | `app.metabase.cve-2023-38646` | `apps.metabase`, safe | Probe, validated (0.46.6) |
| Joomla 3.7.0 | CVE-2017-8917 | `com_fields` ordering injection (a product in MySQL's error) | `app.joomla.cve-2017-8917` | `apps.joomla-fields`, safe | Probe, validated (3.7.0) |
| Joomla 3.7.0 | CVE-2017-8917 | The same ordering injection (MySQL computes a text into its error) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (3.7.0) |
| Drupal 7 | CVE-2014-3704 | Drupalgeddon: `name[]` keys reach SQL (a product in MySQL's error) | `app.drupal.cve-2014-3704` | `apps.drupalgeddon`, safe | Probe, validated (7.31) |
| Joomla 4 | CVE-2023-23752 | The web services API lists the configuration for `public=true` (only setting names kept) | `app.joomla.cve-2023-23752` | `apps.joomla-api`, safe | Probe, validated (4.2.7) |
| Drupal 8 | CVE-2018-7600 | Drupalgeddon2: a `#post_render` sprintf formats a marker | `app.drupal.cve-2018-7600` | `apps.drupal`, safe | Probe, validated (8.5.0) |
| Drupal 8 | CVE-2019-6340 | REST unserializes a link field's options before checking permissions (a Guzzle FnStream calls `phpinfo()`; nothing created) | `app.drupal.cve-2019-6340` | `apps.drupal-rest`, safe | Probe, validated (8.6.9) |
| Drupal (PostgreSQL) | CVE-2026-9082 | A JSON:API filter value's array key goes into the entity query's placeholder name (PDO's error shows the marker) | `app.drupal.cve-2026-9082` | `apps.drupal-jsonapi`, safe | Probe, validated (11.3.9) |
| Drupal | CVE-2026-154269 | JSON:API filter paths through a reference's meta property reach fields past access checks (the path taken; fixed releases refuse it) | `app.drupal.cve-2026-154269` | `apps.drupal-jsonapi`, safe (firm) | Probe, validated (11.3.9, 11.3.10, 11.4.14) |
| Grafana | CVE-2021-43798 | Plugin path traversal (reads its own defaults.ini) | `app.grafana.cve-2021-43798` | `apps.grafana-traversal`, safe | Probe, validated (8.2.6) |
| Grafana | CVE-2021-43798 | The same, from a bundled plugin's directory (the product catalog names it; reads /etc/passwd) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (8.2.6) |
| Grafana | CVE-2025-4123 | A static path's encoded climb redirected to `/\<host>` (an open redirect) | `app.grafana.cve-2025-4123` | `apps.grafana-redirect`, safe | Probe, validated (11.6.0) |
| Grafana | CVE-2024-9264 | SQL expressions run DuckDB as written (`read_blob('/etc/passwd')`; with the scan's credentials) | `app.grafana.cve-2024-9264` | `apps.grafana-sql`, safe | Probe, validated (11.0.0) |
| Grafana | CVE-2021-39226 | `/api/snapshots/:key`, the placeholder taken literally, answers the first snapshot without a login (the delete route never asked) | `app.grafana.cve-2021-39226` | `apps.grafana-snapshot`, safe | Probe, validated (8.1.5) |
| Nacos | CVE-2021-29442 | The Derby console runs SQL without credentials (a read-only SELECT) | `app.nacos.cve-2021-29442` | `apps.nacos`, safe | Probe, validated (1.4.0) |
| Nacos | CVE-2021-29441 | Authentication bypassed by `User-Agent: Nacos-Server` | `app.nacos.cve-2021-29441` | `apps.nacos`, safe | Probe, validated (1.4.0) |
| Apache Airflow | CVE-2020-17526 | Sessions signed with the default `secret_key` (`temporary_key`), verified offline | `app.airflow.cve-2020-17526` | `http.flask-session`, safe | Probe, validated (1.10.10, 1.10.11) |
| Apache Airflow | CVE-2020-13927 | The experimental REST API open without credentials | `app.airflow.cve-2020-13927` | `apps.airflow`, safe | Probe |
| Apache Airflow | CVE-2020-11978 | The example DAG runs a triggered run's message as a shell command | `app.airflow.cve-2020-11978` | `apps.airflow`, safe (read); dangerous (a run printing a computed marker) | Probe, validated (1.10.10) |
| Apache Druid | CVE-2021-25646 | JavaScript turned on by the sampler's spec, and run | `app.druid.cve-2021-25646` | `apps.druid`, safe | Probe, validated (0.20.0) |
| Apache Druid | CVE-2023-25194 | The sampler's Kafka properties run kafka-clients' JndiLoginModule (an out-of-band LDAP lookup) | `app.druid.cve-2023-25194` | `apps.druid-kafka-jndi`, safe (with `--oob`) | Probe, validated (25.0.0) |
| Apache Druid | CVE-2021-36749 | The sampler's HTTP input source reads `file:` URIs (/etc/passwd; the product catalog gives the request) | `inject.ssrf` | `inject.ssrf`, intrusive (a JSON body) | Generic, validated (0.20.0, 0.20.1) |
| Apache HugeGraph | CVE-2024-27348 | Gremlin sandbox bypassed by renaming the thread (any version without authentication) | `app.hugegraph.cve-2024-27348` | `apps.hugegraph`, safe | Probe, validated (1.2.0, 1.7.0) |
| Apache OFBiz | CVE-2024-45507 | StatsSinceStart, past the login, loads a screen from any URL (an out-of-band fetch) | `app.ofbiz.cve-2024-45507` | `apps.ofbiz-ssrf`, safe (with `--oob`) | Probe, validated (18.12.15) |
| Apache OFBiz | CVE-2024-45195 | viewdatafile (which saves a file read from a URL) renders through `forgotPassword` without a login | `app.ofbiz.cve-2024-45195` | `apps.ofbiz-datafile`, safe (firm) | Probe, validated (18.12.15) |
| Apache OFBiz | CVE-2024-38856 | ProgramExport reached through webtools' main page runs Groovy (an exception holding a computed product) | `app.ofbiz.cve-2024-38856` | `apps.ofbiz-programexport`, safe | Probe, validated (17.12.01 to 18.12.14) |
| Apache OFBiz | CVE-2024-32113, CVE-2024-36104 | ProgramExport through `forgotPassword;/` and `/%2e/%2e/`; every release they affect also has CVE-2024-38856, which reports them | `app.ofbiz.cve-2024-38856` | `apps.ofbiz-programexport`, safe | Covered, validated (18.12.12, 18.12.13) |
| Apache OFBiz | CVE-2023-51467 | Authentication bypass (`requirePasswordChange=Y`) | `app.ofbiz.cve-2023-51467` | `apps.ofbiz`, safe | Probe, validated (18.12.09, 18.12.10) |
| Apache OFBiz | CVE-2020-9496 | XML-RPC deserializes objects without credentials | `app.ofbiz.cve-2020-9496` | `apps.ofbiz`, safe (certain with `--oob`: URLDNS) | Probe, validated (17.12.01) |
| Apache OFBiz | CVE-2020-9496 | The same, from an XML-RPC call given as `--data` (a URLDNS lookup with `--oob`) | `inject.deserialization` | `inject.deserialization`, intrusive (with `--oob`) | Generic, validated (17.12.01) |
| Apache OFBiz | CVE-2023-49070 | XML-RPC deserialization through the authentication bypass | `app.ofbiz.cve-2023-49070` | `apps.ofbiz`, safe (certain with `--oob`: URLDNS) | Probe, validated (18.12.09) |
| nginx-ui | CVE-2026-27944 | `/api/backup` answers anyone with a backup and its key (only the zip's presence kept) | `app.nginx-ui.cve-2026-27944` | `apps.nginx-ui`, safe | Probe, validated (2.3.2) |
| ComfyUI-Manager | CVE-2025-67303 | Its configuration readable through `/userdata/` | `app.comfyui.cve-2025-67303` | `apps.comfyui-manager`, safe | Probe, validated (3.37) |
| n8n | CVE-2026-21858 | A form webhook takes a JSON body's file entry as an upload (reads /etc/passwd, where the workflow returns it) | `app.n8n.cve-2026-21858` | `apps.n8n-form`, safe | Probe, validated (1.65.0) |
| Budibase | CVE-2026-31816 | Authorization skipped for `?/webhooks/trigger` (the integrations list, 401 without it) | `app.budibase.cve-2026-31816` | `apps.budibase-webhook`, safe | Probe, validated (3.31.4) |
| DataEase | CVE-2024-56511 | The token filter's allow list sees `/geo/../` (the datasource types) | `app.dataease.cve-2024-56511` | `apps.dataease`, safe | Probe, validated (2.10.3) |
| DataEase | CVE-2025-49001 | A token with a bad signature still reaches the controller | `app.dataease.cve-2025-49001` | `apps.dataease`, safe (firm) | Probe, validated (2.10.3, 2.10.7) |
| DataEase | CVE-2025-32966 | Through CVE-2025-49001's token, the datasource check runs an H2 URL's INIT (an error naming a random table) | `app.dataease.cve-2025-32966` | `apps.dataease`, safe | Probe, validated (2.10.3, 2.10.7) |
| Flowise | CVE-2024-31621 | The API's credential check matches `/api/v1/` as written: `/API/v1/...` answered without it | `http.forbidden.bypass` | `http.forbidden-bypass` with `discovery.render`, safe | Generic, validated (1.8.0) |
| NocoDB | CVE-2023-35843 | `/download/` climbs out with `../` (reads /etc/passwd) | `http.static-traversal` | `http.static-traversal` with `discovery.product-endpoints`, safe | Generic, validated (0.106.0) |
| JimuReport | CVE-2023-4450 | FreeMarker in `queryFieldBySql` (a String built with `ObjectConstructor`, holding a marker and a product) | `app.jimureport.cve-2023-4450` | `apps.jimureport`, safe | Probe, validated (1.6.0) |
| MinIO | CVE-2023-28432 | A cluster's bootstrap check returns its environment, root credentials with it (only variable names kept) | `app.minio.cve-2023-28432` | `apps.minio-bootstrap`, safe | Probe, validated (RELEASE.2023-02-27, cluster) |
| Apache HugeGraph | CVE-2024-43441 | The default JWT secret signs an admin token (lists graphs) | `app.hugegraph.cve-2024-43441` | `apps.hugegraph-jwt`, safe | Probe, validated (1.3.0) |
| XWiki | CVE-2025-24893 | SolrSearch's RSS search text runs Groovy (a printed marker and product) | `app.xwiki.cve-2025-24893` | `apps.xwiki-groovy`, safe | Probe, validated (15.5.3, 15.10.10) |
| XWiki | CVE-2024-31982 | DatabaseSearch's search text runs Groovy (a printed marker and product) | `app.xwiki.cve-2024-31982` | `apps.xwiki-groovy`, safe | Probe, validated (15.5.3) |
| XWiki | CVE-2024-21650 | Self-registration renders the first name as wiki syntax (`{{async}}{{groovy}}`, a printed product; an account registered) | `app.xwiki.cve-2024-21650` | `apps.xwiki-register`, intrusive | Probe, validated (15.5.2) |
| calibre | CVE-2024-6781 | The content server's export command reads any file as a book's extra file (reads /etc/passwd) | `app.calibre.cve-2024-6781` | `apps.calibre-export`, safe | Probe, validated (7.14.0) |
| Zabbix | CVE-2016-10134 | `jsrpc.php`'s `profileIdx2` reaches an INSERT, without a login (MySQL computes a text into its error) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (3.0.3) |
| Zabbix | CVE-2022-23134 | `setup.php`'s database form served to an unsigned session cookie of `{"step":6}` | `app.zabbix.cve-2022-23134` | `apps.zabbix-setup`, safe | Probe, validated (5.4.8) |
| Cacti | CVE-2023-39361 | `graph_view.php`'s `rfilter` reaches SQL, for the guest (boolean-based) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (1.2.24) |
| Cacti | CVE-2022-46169 | `remote_agent.php` trusts `X-Forwarded-For: 127.0.0.1` before the `poller_id` command injection (release from `include/cacti_version`) | `app.cacti.cve-2022-46169` | `apps.cacti-remote-agent`, safe | Probe, validated (1.2.22) |
| phpMyAdmin | CVE-2018-12613 | `index.php?target=` includes a file past an allow list cut at `?` (reads /etc/passwd) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (4.8.1) |
| mongo-express | CVE-2019-10758 | `/checkValid` evaluates documents with `Function` reachable (a condition on `process.pid`) | `app.mongo-express.cve-2019-10758` | `apps.mongo-express`, safe | Probe, validated (0.53.0) |
| Apache Spark | CVE-2022-33891 | `doAs` command injection in the web UI (with ACLs on) | `app.spark.cve-2022-33891` | `apps.spark`, safe (firm: version and ACLs; certain with `--oob`); intrusive (timed sleeps) | Probe, validated (3.2.1) |
| Apache Spark | CVE-2022-33891 | The same, `doAs` (a delay) | `inject.cmdi` | `inject.cmdi`, intrusive | Generic, validated (3.2.1) |
| Apache Superset | CVE-2023-27524 | Session signed with a known key (defaults, documented examples), any version | `app.superset.cve-2023-27524` | `http.flask-session`, safe | Probe, validated (2.0.1, 4.1.1) |
| WordPress | CVE-2026-63030, CVE-2026-60137 | wp2shell: unauthenticated SQL injection to code execution | `app.wordpress.cve-2026-63030` | `apps.wordpress.wp2shell`, safe | Probe |
| Kubio AI Page Builder (WordPress plugin) | CVE-2025-2294 | A query parameter names a file to include (reads /etc/passwd) | `app.wordpress.cve-2025-2294` | `apps.wordpress-kubio`, safe | Probe, validated (2.5.1) |
| File Manager (WordPress plugin) | CVE-2020-25213 | elFinder's connector answers anyone (its directory listed; nothing uploaded) | `app.wordpress.cve-2020-25213` | `apps.wordpress-file-manager`, safe | Probe, validated (6.0) |
| Social Warfare (WordPress plugin) | CVE-2019-9978 | `swp_url` fetches a URL and evaluates what it holds (firm from the readme; certain with `--oob`: the out-of-band host fetched, nothing evaluated) | `app.wordpress.cve-2019-9978` | `apps.wordpress-social-warfare`, safe | Probe, validated (3.5.2) |
| WordPress | CVE-2026-87902 | `pagename` climbs out of a theme's `page-` directory and `get_page_template()` includes core's `wp-links-opml.php` (its OPML on a page's URL) | `app.wordpress.cve-2026-87902` | `apps.wordpress-template`, safe | Probe, validated (7.1.1) |
| JCE (Joomla extension) | CVE-2026-48907 | Administration tasks answer the site's `index.php` without credentials (`cpanel.feed` read) | `app.joomla.cve-2026-48907` | `apps.joomla-jce`, safe | Probe, validated (2.9.99.4) |
| Loginizer (WordPress plugin) | CVE-2020-27615 | A failed sign-in's username reaches SQL (not tried: each try counts toward its lockout) | `app.wordpress.cve-2020-27615` | `apps.wordpress-loginizer`, safe | Version (readme), validated (1.6.3) |
| WP Fastest Cache (WordPress plugin) | CVE-2023-6063 | A wordpress_logged_in cookie's user name reaches SQL (time-based, balanced) | `app.wordpress.cve-2023-6063` | `apps.wordpress-fastest-cache`, intrusive | Probe, validated (1.2.1) |
| WooCommerce Payments (WordPress plugin) | CVE-2023-28121 | A header names the user a request runs as (users/me answered as user 1) | `app.wordpress.cve-2023-28121` | `apps.wordpress-woocommerce-payments`, safe | Probe, validated (5.6.1) |
| Really Simple Security (WordPress plugin) | CVE-2024-10924 | Its two-factor step signs in without checking the nonce (a cookie for a user no site has) | `app.wordpress.cve-2024-10924` | `apps.wordpress-really-simple-security`, safe | Probe, validated (9.1.1) |
| NotificationX (WordPress plugin) | CVE-2024-1698 | The analytics route's `type` is a column name in an UPDATE (a sleep that keeps its WHERE) | `app.wordpress.cve-2024-1698` | `apps.wordpress-notificationx`, intrusive | Probe, validated (2.8.2) |
| Secure Copy Content Protection (WordPress plugin) | CVE-2021-24931 | `admin-ajax.php`'s export takes `sccp_id[]` into SQL (time-based; the action from the product catalog) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (2.8.1) |
| Perfect Survey (WordPress plugin) | CVE-2021-24762 | `admin-ajax.php`'s `get_question` takes `question_id` into SQL (time-based; the action from the product catalog) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (1.5.1) |
| Simple File List (WordPress plugin) | CVE-2022-1119 | The download script serves an absolute path (`eeFile=/etc/passwd`; the script from the product catalog) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (3.2.7) |
| Documentor (WordPress plugin) | CVE-2022-0773 | `admin-ajax.php`'s guide search takes `docid` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (1.5.3) |
| RSVPMaker (WordPress plugin) | CVE-2022-1453 | The schedule route takes the query string's `post_id` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (9.2.5) |
| Simple Link Directory (WordPress plugin) | CVE-2022-0760 | `admin-ajax.php`'s upvote takes `post_id` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (7.7.1) |
| Web Directory Free (WordPress plugin) | CVE-2024-3552 | `admin-ajax.php`'s marker information takes `locations_ids[]` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (1.6.9) |
| Personal Dictionary (WordPress plugin) | CVE-2022-1013 | `admin-ajax.php`'s word game takes `groupsIds[]` into SQL (four queries) (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (1.3.3) |
| WP Hotel Booking (WordPress plugin) | CVE-2024-3605 | The rooms search route puts `room_type` in a double-quoted list (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (2.0.9.2) |
| Ubigeo de Perú (WordPress plugin) | CVE-2022-0814 | `admin-ajax.php`'s address provinces take `idDepa` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (3.6.3) |
| Page View Count (WordPress plugin) | CVE-2022-0434 | The view route takes the query string's `post_ids` into SQL (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (2.4.14) |
| Asgaros Forum (WordPress plugin) | CVE-2021-24827 | The forum page's `subscribe_topic` reaches SQL, for anyone (time-based; the input from the product catalog) | `inject.sqli` | `inject.sqli`, intrusive | Generic, validated (1.15.12) |
| WooCommerce (WordPress plugin) | CVE-2021-32790 | The Store API's attribute count taxonomy, decoded twice more, reaches SQL (a sleep encoded three times) | `app.wordpress.cve-2021-32790` | `apps.woocommerce`, safe | Probe, validated (5.5.0) |
| Paid Memberships Pro (WordPress plugin) | CVE-2023-23488 | Its REST order route's `code` reaches SQL (time-based; a route refused until sent `code`) | `inject.sqli` | `inject.sqli` with `discovery.params`, `discovery.product-endpoints`, intrusive | Generic, validated (2.9.7) |
| LearnPress (WordPress plugin) | CVE-2023-6567 | The course list's REST route `order_by` reaches SQL (time-based; not in the REST index) | `inject.sqli` | `inject.sqli` with `discovery.product-endpoints`, intrusive | Generic, validated (4.2.5.7) |
| LearnPress (WordPress plugin) | CVE-2024-8522 | Its REST courses route's `c_only_fields` reaches SQL | `inject.sqli` | `inject.sqli` with `discovery.product-endpoints`, intrusive | Generic, validated (4.2.7) |
| LearnPress (WordPress plugin) | CVE-2024-8529 | The same through `c_fields` | `inject.sqli` | `inject.sqli` with `discovery.product-endpoints`, intrusive | Generic, validated (4.2.7) |
| Kubio AI Page Builder (WordPress plugin) | CVE-2025-2294 | The same, its classic-template parameter | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (2.5.1) |
| WP Statistics (WordPress plugin) | CVE-2021-24340 | SQL injection, time-based (signed in) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (13.0.7) |
| Duplicator (WordPress plugin) | CVE-2020-11738 | Its download action reads any file (`file=`; the product catalog names the action) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (1.3.26) |
| WP Google Maps (WordPress plugin) | CVE-2019-10692 | Its REST markers route puts `fields` in the SELECT, time-based (the product catalog names the route) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (7.11.17) |
| Apache Solr | CVE-2019-0193, CVE-2019-17558 | The admin API these use, open without credentials | `app.solr.admin-unauthenticated` | `discovery.files`, safe | Probe (exposure) |
| Apache Solr | CVE-2024-45216 | A PKI header and a path ending `:/admin/info/key` skip authentication (lists collections) | `app.solr.cve-2024-45216` | `apps.solr-pki`, safe | Probe, validated (9.6.1) |
| Apache Solr | CVE-2021-27905 | The replication handler fetches from any `masterUrl` (a made-up host, named in its details as tried) | `app.solr.cve-2021-27905` | `apps.solr-replication`, intrusive | Probe, validated (8.8.1) |
| Apache Solr | CVE-2017-12629 | The XML query parser resolves external entities in `q` (a missing file named in its error; the select URL given) | `inject.xxe` | `inject.xxe`, safe | Generic, validated (7.0.1) |
| Apache SkyWalking | CVE-2020-13921 | H2 storage: GraphQL's `searchEndpoint` keyword reaches a LIKE unescaped (a syntax error its doubled quote doesn't cause) | `inject.sqli` | `inject.sqli`, safe | Generic, validated (6.5.0, 7.0.0) |
| Apache SkyWalking | CVE-2020-9483 | H2, MySQL, TiDB storage: a metrics query's metric id reaches the SQL (a UNION row's computed value in the error) | `app.skywalking.cve-2020-9483` | `apps.skywalking-sqli`, safe | Probe, validated (6.5.0, 7.0.0) |
| Adobe ColdFusion | CVE-2010-2861 | The administrator's `enter.cfm` reads the file its `locale` names, cut at a null byte (/etc/passwd; the product catalog gives the page) | `inject.path-traversal` | `inject.path-traversal`, safe | Generic, validated (8.0.1) |
| Adobe ColdFusion | CVE-2023-26360 | A CFC asked with `_cfclient=true` includes the file `_variables` names as a class (`/etc/passwd`) | `app.coldfusion.cve-2023-26360` | `apps.coldfusion`, safe | Probe, validated (2021 Update 5) |
| Gogs | CVE-2022-31038 | Stored XSS in a user's full name | `inject.xss.stored` | `inject.xss.stored`, intrusive | Generic, validated (0.12.8) |
| MantisBT | CVE-2018-14504 | Stored XSS in a saved filter's name | `inject.xss.stored` | `inject.xss.stored`, intrusive | Generic, validated (2.15.0) |
| MantisBT | CVE-2018-16514 | `view_filters_page.php` writes its PATH_INFO into its links unescaped (signed in) | `inject.xss.reflected` | `inject.xss`, safe | Generic, validated (2.15.0) |
| Kimai | CVE-2026-28685 | IDOR: another team's invoices through the API | `auth.access.idor` | `auth.cross-account`, safe | Generic, validated |
| Thunderdome | CVE-2021-41232 | LDAP injection in the sign-in (wildcard name) | `inject.ldap` | `auth.ldap-login`, safe | Generic, validated (1.16.2) |
| Moonraker | CVE-2026-24130 | LDAP injection in the sign-in | `inject.ldap` | `inject.ldap`, safe | Generic, validated (0.9.3) |
| SAML libraries (python-saml, ruby-saml, and others) | CVE-2017-11427 and its family | NameID read only up to a comment | `auth.saml.comment-truncation` | `auth.saml`, intrusive | Weakness |
| D-Link routers | CVE-2015-2051 | HNAP's `SOAPAction` header runs in a shell (a delay) | `app.dlink.cve-2015-2051` | `apps.dlink-router`, safe | Probe, validated (DIR-645 1.04B12; 1.05B01 fixed) |
| D-Link routers | CVE-2018-6530 | `soap.cgi`'s `service` runs in a shell, on the UPnP port (a delay) | `app.dlink.cve-2018-6530` | `apps.dlink-router`, safe | Probe, validated (DIR-868L 1.12B04) |
| D-Link routers | CVE-2019-17621 | `gena.cgi`'s `service` runs in a shell on SUBSCRIBE, on the UPnP port (a delay) | `app.dlink.cve-2019-17621` | `apps.dlink-router`, safe | Probe, validated (DIR-868L 1.12B04) |
| D-Link routers | CVE-2019-16920 | `apply_sec.cgi`'s ping test runs its address in a shell (the page's "is alive" follows whether a sum is right) | `app.dlink.cve-2019-16920` | `apps.dlink-router`, safe | Probe, validated (DIR-866L 1.03B04) |
| D-Link routers | CVE-2021-40655 | `getcfg.php` answers the configuration to `AUTHORIZED_GROUP=1` (reads the clock; the accounts are in the same reach) | `app.dlink.cve-2021-40655` | `apps.dlink-router`, safe | Probe, validated (DIR-645 1.04B12 and 1.05B01, DIR-868L 1.12B04) |
| D-Link routers | CVE-2024-0769 | `hedwig.cgi` reads configuration files outside its directory (the clock's) | `app.dlink.cve-2024-0769` | `apps.dlink-router`, safe | Probe, validated (DIR-645 1.04B12 and 1.05B01, DIR-868L 1.12B04) |
| D-Link NAS | CVE-2019-16057 | `login_mgr.cgi`'s `port` runs in a shell (time-based, from the sign-in form) | `inject.cmdi` | `inject.cmdi`, intrusive | Generic, validated (DNS-320 2.05B08) |
| D-Link NAS | CVE-2020-25506 | `system_mgr.cgi` answers without a session (tentative at safe), and its time server runs in a shell (intrusive: the page answers early when a sum is right; the setting put back) | `app.dlink.cve-2020-25506` | `apps.dlink-nas`, safe and intrusive | Probe, validated (DNS-320 2.00; 2.05B08 wants a session) |
| D-Link NAS | CVE-2024-3272 | `nas_sharing.cgi` lets the system account `messagebus` in without a password (an account that doesn't exist is refused) | `app.dlink.cve-2024-3272` | `apps.dlink-nas`, safe | Probe, validated (DNS-320L 1.11B01) |
| D-Link NAS | CVE-2024-3273 | `nas_sharing.cgi`'s `system` runs a command (`expr` adds two numbers) | `app.dlink.cve-2024-3273` | `apps.dlink-nas`, safe | Probe, validated (DNS-320L 1.11B01) |
| DrayTek Vigor | CVE-2020-8515 | The sign-in's `keyPath` runs in a shell (`expr` subtracts two numbers) | `app.draytek.cve-2020-8515` | `apps.draytek`, safe | Probe, validated (Vigor2960 1.4.4; 1.5.1 fixed) |
| DrayTek Vigor | CVE-2020-15415 | An uploaded file's name runs in a shell in `cvmcfgupload` (`expr`; one byte may stay on the device). NVD has it fixed in 1.5.1, where it still runs | `app.draytek.cve-2020-15415` | `apps.draytek`, intrusive | Probe, validated (Vigor2960 1.4.4, 1.5.1) |
| NETGEAR routers | CVE-2016-6277 | The path after `/cgi-bin/;` runs in a shell (`printf` of a sum) | `app.netgear.cve-2016-6277` | `apps.netgear`, safe | Probe, validated (R7000 1.0.7.2) |
| NETGEAR access points | CVE-2016-1555 | `boardDataWW.php`'s `macAddress` runs in a shell (a delay) | `app.netgear.cve-2016-1555` | `apps.netgear`, safe | Probe, validated (WNAP320 2.0.3; 3.0.5.0 fixed) |
| NETGEAR routers | CVE-2017-5521 | `passwordrecovered.cgi` shows the admin password for the number a refused sign-in gives (the password isn't kept) | `app.netgear.cve-2017-5521` | `apps.netgear`, safe | Probe, validated (R8500 1.0.2.26; 1.0.2.100 fixed) |
| NETGEAR modem routers | CVE-2017-6077 | `ping.cgi`'s `ping_IPAddr` runs in a shell (signed in; a delay) | `app.netgear.cve-2017-6077` | `apps.netgear`, safe | Probe, validated (DGN2200 1.0.0.50) |
| NETGEAR modem routers | CVE-2017-6334 | `dnslookup.cgi`'s `host_name` runs in a shell (signed in; a delay) | `app.netgear.cve-2017-6334` | `apps.netgear`, safe | Probe, validated (DGN2200 1.0.0.50) |
| TRENDnet and D-Link routers | CVE-2015-1187 | `ping.ccp`'s `ping_addr` runs in a shell (the ping succeeds or fails by what the shell works out for its address) | `app.trendnet.cve-2015-1187` | `apps.trendnet`, safe | Probe, validated (TEW-731BR 2.01b01, and 2.02b01, which refuses the published payloads but not a newline) |
| DrayTek VigorConnect | CVE-2021-20123 | `DownloadFileServlet` reads any file (`/etc/passwd` or `win.ini`) | `app.vigorconnect.cve-2021-20123` | `apps.vigorconnect`, safe | Probe, validated (1.5.2; 1.6.1 fixed) |
| DrayTek VigorConnect | CVE-2021-20124 | `WebServlet` reads any file (the same) | `app.vigorconnect.cve-2021-20124` | `apps.vigorconnect`, safe | Probe, validated (1.5.2; 1.6.1 fixed) |
| Ubiquiti UniFi OS | CVE-2026-34908, CVE-2026-34909 | `../`, encoded, after a path open to everyone reaches an internal page (its own error, and a 401 asked for plainly) | `app.unifi-os.cve-2026-34908` | `apps.unifi-os`, safe | Probe, validated (UniFi OS Server 5.0.6; 5.0.8 fixed) |
| Ubiquiti UniFi OS | CVE-2026-34910 | That page's `pkg_name` runs in a shell (a delay) | `app.unifi-os.cve-2026-34910` | `apps.unifi-os`, safe | Probe, validated (UniFi OS Server 5.0.6; 5.0.8 fixed) |
| Unraid | CVE-2020-5849 | A path under an open image's is a page of the console (its version) | `app.unraid.cve-2020-5849` | `apps.unraid`, safe | Probe, validated (the web interface of 6.8.0; 6.8.1 fixed) |
| Unraid | CVE-2020-5847 | That page runs PHP from the query (prints a sum) | `app.unraid.cve-2020-5847` | `apps.unraid`, safe | Probe, validated (the web interface of 6.8.0; 6.8.1 fixed) |
| Tenda routers | CVE-2020-10987, CVE-2018-14558 | `/goform/setUsbUnload`'s `deviceName` runs in a shell (a delay). The second is the same page on the AC7, AC9 and AC10, not run on those | `app.tenda.cve-2020-10987` | `apps.tenda`, safe | Probe, validated (AC15 15.03.05.19) |
| TP-Link Archer AX21 | CVE-2023-1389 | The page that sets the country runs it in a shell, without a sign-in (a delay; the country put back) | `app.tplink.cve-2023-1389` | `apps.tplink`, intrusive | Probe, validated (V1.20 build 200518; 230426 fixed) |
| TP-Link routers | CVE-2015-3035 | `/login/` climbs out with `../`, for a request with the router's own `Referer` (reads /etc/passwd) | `http.static-traversal` | `http.static-traversal`, safe | Generic, validated (TL-WR841N V9 150104; 150310 fixed) |
| ASUS routers | CVE-2021-32030 | A session token that starts with a zero byte signs in, for the ASUS app's `User-Agent` (reads the model) | `app.asus.cve-2021-32030` | `apps.asus`, safe | Probe, validated (GT-AC2900 386.41793; 386.45956 fixed) |

## TLS

### Implementations

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| OpenSSL | CVE-2014-0160 | Heartbleed | `tls.heartbleed` | `tls.heartbleed`, safe | Probe |
| OpenSSL | CVE-2014-0224 | CCS injection | `tls.ccs-injection` | `tls.ccs-injection`, safe | Probe |
| OpenSSL | CVE-2016-2107, CVE-2019-1559 | CBC padding oracles | `tls.cbc.padding-oracle` | `tls.padding-oracle`, safe | Probe |
| OpenSSL | CVE-2020-1968 | Raccoon: Diffie-Hellman key reuse | `tls.dh.key-reuse` | `tls.config`, safe | Weakness |
| Debian OpenSSL | CVE-2008-0166 | Predictable keys in the certificate | `tls.cert.debian-weak-key` | `tls.certificate`, passive | Probe |
| Infineon RSA library | CVE-2017-15361 | ROCA keys in the certificate | `tls.cert.roca` | `tls.certificate`, passive | Probe |
| F5 BIG-IP | CVE-2016-9244 | Ticketbleed | `tls.ticketbleed` | `tls.ticketbleed`, safe | Probe |
| Erlang/OTP | CVE-2017-1000385 | ROBOT: a Bleichenbacher oracle (other vendors' ROBOT CVEs too) | `tls.robot` | `tls.robot`, safe | Probe, validated (20.1.6) |
| Postfix and other mail servers | CVE-2011-0411 | STARTTLS command injection | `tls.starttls.injection` | `tls.starttls-injection`, safe | Probe |

### Protocol and configuration

| CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|
| CVE-2016-0800 | DROWN (SSL 2.0) | `tls.drown` | `tls.config`, safe | Weakness |
| CVE-2014-3566 | POODLE (SSL 3.0 with CBC) | `tls.poodle` | `tls.config`, safe | Weakness |
| CVE-2014-8730 | POODLE-TLS (padding not checked) | `tls.cbc.poodle-tls` | `tls.padding-oracle`, safe | Probe |
| CVE-2009-3555 | Insecure renegotiation | `tls.renegotiation.insecure` | `tls.features`, safe | Weakness |
| CVE-2012-4929 | CRIME (TLS compression) | `tls.compression` | `tls.features`, safe | Weakness |
| CVE-2015-7575 | SLOTH (MD5 handshake signatures) | `tls.sigalg.md5` | `tls.config`, safe | Weakness |
| CVE-2011-3389 | BEAST (CBC in TLS 1.0) | `tls.protocol.deprecated` | `tls.config`, safe | Weakness |
| CVE-2013-0169 | LUCKY13 (CBC suites) | `tls.cipher.cbc` | `tls.config`, safe | Weakness |
| CVE-2013-2566, CVE-2015-2808 | Bar Mitzvah and NOMORE (RC4) | `tls.cipher.rc4` | `tls.config`, safe | Weakness |
| CVE-2016-2183 | SWEET32 (3DES) | `tls.cipher.3des` | `tls.config`, safe | Weakness |
| CVE-2015-0204 | FREAK (export RSA) | `tls.cipher.export` | `tls.config`, safe | Weakness |
| CVE-2015-4000 | Logjam (export or weak DH) | `tls.cipher.export`, `tls.dh.broken`, `tls.dh.weak` | `tls.config`, safe | Weakness |
| CVE-2013-3587 | BREACH (compressed responses with a secret and reflected input) | `http.breach` | `http.breach`, safe | Weakness |

## SSH

| Product | CVE | What | Rule | Check, level | Kind |
|---|---|---|---|---|---|
| OpenSSH | CVE-2024-6387 | regreSSHion | `ssh.openssh.cve-2024-6387` | `ssh.vulnerabilities`, passive | Probe (version; distribution builds compared) |
| OpenSSH | CVE-2026-123158 | sshole: password bypass on musl | `ssh.openssh.cve-2026-123158` | `ssh.vulnerabilities`, passive; confirmed by `ssh.sshole`, dangerous | Probe (version, then confirmed) |
| OpenSSH | CVE-2023-25136 | Pre-authentication double free (9.1p1) | `ssh.openssh.cve-2023-25136` | `ssh.vulnerabilities`, passive | Probe (version) |
| OpenSSH | CVE-2025-26466 | Pre-authentication resource exhaustion | `ssh.openssh.cve-2025-26466` | `ssh.vulnerabilities`, passive | Probe (version) |
| OpenSSH | CVE-2018-15473, CVE-2016-6210 | User enumeration | `ssh.openssh.user-enumeration` | `ssh.vulnerabilities`, passive | Probe (version) |
| libssh | CVE-2018-10933 | Server authentication bypass | `ssh.libssh.cve-2018-10933` | `ssh.vulnerabilities`, passive | Probe (version) |
| Erlang/OTP | CVE-2025-32433 | Pre-authentication code execution | `ssh.erlang.cve-2025-32433` | `ssh.vulnerabilities`, passive | Probe (version) |
| Dropbear | CVE-2016-7406, CVE-2016-7407 | Format string and other flaws before 2016.74 | `ssh.dropbear.cve-2016-7406` | `ssh.vulnerabilities`, passive | Probe (version) |
| Debian OpenSSL | CVE-2008-0166 | Predictable host keys | `ssh.hostkey.debian-weak` | `ssh.hostkeys`, safe | Probe |
| Infineon RSA library | CVE-2017-15361 | ROCA host keys | `ssh.hostkey.roca` | `ssh.hostkeys`, safe | Probe |
| (protocol) | CVE-2023-48795 | Terrapin | `ssh.terrapin` | `ssh.algorithms`, passive | Weakness |
| (protocol) | CVE-2008-5161 | CBC mode ciphers | `ssh.cipher.cbc` | `ssh.algorithms`, passive | Weakness |
