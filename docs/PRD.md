# **PortLens — Software Requirements Specification & Implementation PRD**

Product specification

Windows desktop

MVP + Roadmap

[Browse thousands of Topology Map images for design inspiration | Dribbble](https://images.openai.com/static-rsc-4/0on3a8mtHt2jlnpeleAcilUo1JQ6onu-HJx-2kG-ImfCx04a1inTCtEE843WvR80QZpzg8R1MjXVUvpkYe54yXTEq9uOp9qkHovDemVRzPRySC7nryitvZTyu6VcVq9me74gvTPj_JfMLweIQeILqH1KcvqwRcJg3xI_jTdXtRA?purpose=inline)

[dribbble.com](https://dribbble.com/search/topology-map?utm_source=chatgpt.com)

**Product:** PortLens\
**Category:** Windows System, Network & Privacy Security Monitor\
**Platform:** Windows 10/11 (64-bit)\
**Interface:** Advanced\
**Security model:** Monitor + User-approved intervention\
**Architecture:** Tauri 2 + React + Rust + SQLite\
**Development approach:** Solo developer, modular architecture\
**Primary language:** English (Azerbaijani localization can follow)

# **1. Product vision**

PortLens Windows kompüterində işləyən proseslər, şəbəkə bağlantıları, açıq portlar və məxfiliklə əlaqəli sistem fəaliyyətləri haqqında vahid, detallı və real-time məlumat təqdim edən desktop security intelligence tətbiqidir.

Məhsulun əsas məqsədi istifadəçiyə aşağıdakı suallara cavab verməkdir:

1. Kompüterimdə hazırda hansı proqramlar işləyir?
2. Hansı proqramlar internetə qoşulub?
3. Hansı proqramlar port açıb və hansı portları dinləyir?
4. Hansı proqramlar kamera və mikrofondan istifadə edir?
5. Hansı proqramlar Windows başladıqda avtomatik işə düşür?
6. Hansı proseslər qeyri-adi davranış göstərir?
7. İstənilən tətbiqin internet bağlantısını necə bloklaya bilərəm?
8. Kompüterimdə baş verən təhlükəsizlik hadisələrinin tarixçəsini necə görə bilərəm?

**Məhsulun əsas fəlsəfəsi:**

PortLens istifadəçinin kompüterində nə baş verdiyini gizlətməyən, məlumatları aydın göstərən və müdaxilə qərarını istifadəçiyə saxlayan məhsul olmalıdır.

## **1.1 Məhsulun mövqeləndirilməsi**

PortLens antivirus deyil, EDR platforması deyil və Wireshark alternativi kimi təqdim edilməməlidir.

| Məhsul           | Əsas fokus                                      |
| ---------------- | ----------------------------------------------- |
| Task Manager     | Process və resurslar                            |
| Resource Monitor | Sistem və şəbəkə resursları                     |
| TCPView          | TCP/UDP bağlantıları                            |
| GlassWire        | Şəbəkə fəaliyyəti və monitorinq                 |
| PortLens         | Process + Network + Privacy + Security Timeline |

PortLens-in fərqləndirici xüsusiyyəti məlumatların bir-biri ilə əlaqələndirilməsidir.

Məsələn, istifadəçi sadəcə 443 portuna qoşulan IP ünvanını görməməlidir. O, həmin bağlantının hansı executable tərəfindən yaradıldığını, prosesin haradan başladığını, digital signature vəziyyətini və bu bağlantının əvvəlki tarixçəsini də görməlidir.

# **2. Məhsulun əhatə dairəsi**

## **2.1 MVP modulları**

## **01**

**Dashboard**

Real-time sistem və təhlükəsizlik icmalı

MVP

## **02**

**Network Monitor**

TCP, UDP, IP, port və bağlantı monitorinqi

MVP

## **03**

**Port Manager**

Listening ports və port-to-process əlaqəsi

MVP

## **04**

**Process Intelligence**

Process, parent, executable, CPU və RAM

MVP

## **05**

**Privacy Monitor**

Camera/microphone metadata, startup və background activity

MVP

## **06**

**Security Center**

Rule-based risk detection və xəbərdarlıqlar

MVP

## **07**

**Firewall Manager**

İstifadəçi təsdiqli Windows Firewall qaydaları

MVP

## **08**

**Activity Timeline**

Lokal security event tarixçəsi

MVP

## **09**

**Settings**

Monitorinq, retention, bildiriş və təhlükəsizlik konfiqurasiyası

MVP

## **2.2 MVP xaricində saxlanılacaq funksiyalar**

Bunlar gələcək versiyalar üçün nəzərdə tutulur:

- Kernel-level driver.
- Deep Packet Inspection.
- HTTPS request URL-lərinin oxunması.
- Antivirus və malware quarantine.
- AI-powered cloud threat intelligence.
- Remote device management.
- Cloud account və cross-device synchronization.
- Avtomatik, təsdiqsiz firewall müdaxiləsi.

Bu sərhəd MVP-ni daha təhlükəsiz, idarəolunan və solo development üçün real edir.

# **3. Functional Requirements Specification**

Aşağıdakı tələblər implementasiya zamanı test edilə bilən formada yazılıb.

## **FR-01: Dashboard**

| ID     | Tələb                                 | Prioritet |
| ------ | ------------------------------------- | --------- |
| FR-001 | Aktiv TCP bağlantılarının sayı        | P0        |
| FR-002 | Listening portların sayı              | P0        |
| FR-003 | UDP endpoint sayı                     | P0        |
| FR-004 | Network activity göstərilməsi         | P0        |
| FR-005 | Aktiv network process sayı            | P0        |
| FR-006 | Son security event-lərin göstərilməsi | P0        |
| FR-007 | CPU və RAM göstəriciləri              | P1        |
| FR-008 | Son 24 saatın event statistikası      | P1        |

Dashboard bütün məlumatların vahid mənbəyi olmalıdır. Ayrı-ayrı komponentlər özləri Windows API sorğusu göndərməməlidir.

## **FR-02: Network Monitor**

- TCP IPv4 və IPv6 bağlantıları göstərilməlidir.
- UDP IPv4 və IPv6 endpoint-ləri göstərilməlidir.
- Local address və port göstərilməlidir.
- Remote address və port göstərilməlidir.
- PID və process name göstərilməlidir.
- Connection state göstərilməlidir.
- Connection direction mümkün olduqda müəyyən edilməlidir.
- Yeni bağlantılar real-time aşkar edilməlidir.
- Bağlanan bağlantılar tarixçəyə əlavə edilməlidir.
- Connection-lar üzrə search və filtering dəstəklənməlidir.

Əsas connection status-ları:

- LISTENING
- ESTABLISHED
- TIME_WAIT
- CLOSE_WAIT
- SYN_SENT
- UDP endpoint

UDP TCP kimi connection-oriented deyil. Buna görə UDP endpoint-ləri TCP connection status-ları ilə qarışdırılmamalıdır.

## **FR-03: Port Manager**

Port cədvəli:

| Field      | Description          |
| ---------- | -------------------- |
| Port       | Local port           |
| Protocol   | TCP / UDP            |
| PID        | Process ID           |
| Process    | Process name         |
| State      | Listening / Endpoint |
| Address    | Bind address         |
| Executable | Process path         |
| Publisher  | Signature publisher  |

Port əməliyyatları:

- Process detallarına keçid.
- Port üzrə filter.
- Port tarixçəsinə baxış.
- Process termination üçün təsdiq.
- Port blocking üçün firewall rule wizard.

Vacib: Windows Firewall portu bağlamaq əvəzinə həmin trafikə uyğun qayda tətbiq edir. Portun özünü dayandırmır. Prosesin portu yenidən açması da mümkündür.

## **FR-04: Process Intelligence**

Hər process üçün aşağıdakı məlumatlar təqdim edilməlidir:

- PID.
- Process name.
- Executable path.
- Parent PID.
- Parent process name.
- Creation time.
- CPU usage.
- Working set memory.
- Digital signature status.
- Publisher.
- SHA-256 hash.
- Associated network connections.
- Startup entry status.

Process-lər üçün mümkün vəziyyətlər:

- Running
- Exited
- Access denied
- Process metadata unavailable

PID reuse problemi nəzərə alınmalıdır. Eyni PID daha sonra başqa prosesə aid ola bilər. Buna görə proses identifikasiyası PID ilə yanaşı creation timestamp vasitəsilə aparılmalıdır.

## **FR-05: Privacy Monitor**

Privacy Monitor üç alt moduldan ibarət olmalıdır.

**A. Camera & Microphone**

Windows-un mövcud privacy API və registry məlumatları vasitəsilə mümkün olan istifadə tarixçəsi və indikatorlar göstərilməlidir.

Vacib texniki məhdudiyyət: Windows-un bütün tətbiqlər üçün hər kamera və mikrofon istifadəsini universal, etibarlı real-time izləməyə imkan verən public API-si yoxdur. MVP bu xüsusiyyəti dəstəklənən mənbələrə əsaslanan best-effort monitorinq kimi təqdim etməlidir.

**B. Startup Monitor**

- Registry Run keys.
- RunOnce keys.
- Startup folders.
- Scheduled tasks (seçilmiş metadata).
- Startup item path.
- Publisher və signature status.

**C. Background Activity**

- Process start/stop.
- Network connection creation.
- Listening port changes.
- Application network activity.
- Startup configuration changes.

## **FR-06: Security Center**

MVP-də təhlükə aşkarlanması signature və heuristic əsaslı olmalıdır.

Nümunə qaydalar:

| Rule    | Şərt                                               | Risk              |
| ------- | -------------------------------------------------- | ----------------- |
| SEC-001 | İmzasız executable yeni network connection yaradır | Medium            |
| SEC-002 | Yeni process listening port açır                   | Medium            |
| SEC-003 | Yeni startup item yaranır                          | Medium            |
| SEC-004 | Çoxsaylı qısa müddətli bağlantılar                 | Low/Medium        |
| SEC-005 | Executable path gözlənilməz location-dadır         | Context-dependent |
| SEC-006 | Process öz davranış profilindən kənara çıxır       | Medium            |

Bunlar malware aşkarlanmasının sübutu deyil. Risk score sadəcə araşdırılmalı davranışın prioritetini müəyyənləşdirməlidir.

Hər alert üçün:

- Rule ID.
- Detection time.
- Process identity.
- Evidence.
- Risk level.
- Explanation.
- Suggested action.
- User decision.
- Resolution status.

## **FR-07: Firewall Manager**

Firewall idarəetməsi Windows Defender Firewall API vasitəsilə həyata keçirilməlidir.

Əməliyyatlar:

1. Block application.
2. Allow application.
3. Block remote IP.
4. Block local port.
5. View PortLens-created rules.
6. Enable/disable PortLens rule.
7. Remove PortLens rule.
8. Restore previous rule state where possible.

Bütün müdaxilələr explicit user confirmation tələb etməlidir.

Firewall rule yaradılmazdan əvvəl istifadəçiyə bu məlumatlar göstərilməlidir:

- Rule name.
- Executable path.
- Protocol.
- Local port.
- Remote address.
- Direction.
- Action.
- Profile (Domain, Private, Public).

PortLens yalnız öz yaratdığı qaydaları idarə etməli, istifadəçinin mövcud firewall qaydalarını səssizcə dəyişdirməməlidir.

# **4. Non-Functional Requirements**

## **4.1 Performance**

| Requirement            | Target                                |
| ---------------------- | ------------------------------------- |
| Application startup    | Under 3 seconds on typical hardware   |
| Dashboard initial load | Under 2 seconds after initialization  |
| Network refresh        | Configurable 1–5 seconds              |
| Process refresh        | Configurable 2–5 seconds              |
| UI responsiveness      | No blocking system calls on UI thread |
| Event persistence      | Asynchronous batched writes           |
| Idle CPU overhead      | Target under 2%                       |
| Idle memory            | Target under 150 MB                   |

Bunlar development hədəfləridir, zəmanətli nəticələr deyil. Real Windows sistemlərində benchmark aparılmalıdır.

## **4.2 Reliability**

- Monitorinq engine çöksə, UI tamamilə bağlanmamalıdır.
- SQLite database corruption yoxlanılmalıdır.
- Permission error-lar graceful şəkildə göstərilməlidir.
- Windows restart-dan sonra monitorinq bərpa edilməlidir.
- Process məlumatları əldə edilə bilmədikdə tətbiq crash etməməlidir.
- Firewall əməliyyatları uğursuz olarsa, real nəticə UI-da göstərilməlidir.
- Event-lər duplicate detection mexanizminə malik olmalıdır.

## **4.3 Privacy**

- Default olaraq cloud communication olmamalıdır.
- Analytics və telemetry olmamalıdır.
- Network IP məlumatları lokal saxlanılmalıdır.
- Process command-line məlumatları həssas informasiya ehtiva edə biləcəyi üçün default olaraq tarixçəyə yazılmamalıdır.
- Log retention istifadəçi tərəfindən dəyişdirilə bilməlidir.
- İstifadəçi bütün lokal event tarixçəsini silə bilməlidir.

## **4.4 Compatibility**

- Windows 11 x64.
- Windows 10 x64, dəstəklənən son versiyalarda test edilməklə.
- Standard user mode.
- Administrator elevation tələb edən ayrıca funksiyalar.
- Windows Defender Firewall aktiv olduqda tam firewall inteqrasiyası.

Windows 10-un ümumi dəstəyi 14 oktyabr 2025-də bitib. Buna görə Windows 11 əsas test platforması, Windows 10 isə ayrıca uyğunluq hədəfi olmalıdır.

# **5. Technical Architecture**

## **5.1 High-level architecture**

## **PortLens System Architecture**

**Presentation Layer**

React · TypeScript · Zustand · Recharts

Dashboard · Network · Processes · Privacy · Security

Typed Tauri Commands / Events

**Application Layer — Rust**

Commands · Services · DTOs · Validation

**Network Engine**

TCP · UDP · Ports

**Process Engine**

Process · Metrics

**Privacy Engine**

Startup · Device metadata

**Security Engine**

Rules · Risk scoring

**Firewall Engine**

Windows Firewall

**Event Engine**

ETW · Timeline

**Windows Integration Layer**

IP Helper · ETW · Toolhelp · Win32 · WMI (selective)

Windows Firewall COM API · Registry · DPAPI

**SQLite Persistence**

Processes · Connections · Events · Rules · Settings

### **Architectural principles**

1. UI Windows API ilə birbaşa əlaqə yaratmamalıdır.
2. Bütün system integration Rust service-lər vasitəsilə aparılmalıdır.
3. Hər modul müstəqil test edilə bilməlidir.
4. UI ilə Rust arasında typed DTO-lar istifadə olunmalıdır.
5. Real-time event-lər Tauri event channel vasitəsilə göndərilməlidir.
6. SQLite əməliyyatları UI thread-dən kənarda aparılmalıdır.
7. Privileged operations ayrıca permission boundary daxilində işləməlidir.

## **5.2 Rust module architecture**

```
src-tauri/
├── src/
│   ├── main.rs
│   ├── lib.rs
│   │
│   ├── commands/
│   │   ├── dashboard.rs
│   │   ├── network.rs
│   │   ├── ports.rs
│   │   ├── processes.rs
│   │   ├── privacy.rs
│   │   ├── security.rs
│   │   ├── firewall.rs
│   │   ├── timeline.rs
│   │   └── settings.rs
│   │
│   ├── core/
│   │   ├── config.rs
│   │   ├── errors.rs
│   │   ├── permissions.rs
│   │   ├── scheduler.rs
│   │   └── event_bus.rs
│   │
│   ├── engines/
│   │   ├── network/
│   │   │   ├── tcp.rs
│   │   │   ├── udp.rs
│   │   │   ├── connection_tracker.rs
│   │   │   └── endpoint_resolver.rs
│   │   │
│   │   ├── process/
│   │   │   ├── enumerator.rs
│   │   │   ├── metadata.rs
│   │   │   ├── signature.rs
│   │   │   ├── resource_usage.rs
│   │   │   └── lifecycle.rs
│   │   │
│   │   ├── privacy/
│   │   │   ├── startup.rs
│   │   │   ├── camera.rs
│   │   │   ├── microphone.rs
│   │   │   └── background.rs
│   │   │
│   │   ├── security/
│   │   │   ├── detector.rs
│   │   │   ├── rules.rs
│   │   │   ├── risk_score.rs
│   │   │   └── explain.rs
│   │   │
│   │   └── firewall/
│   │       ├── manager.rs
│   │       ├── rules.rs
│   │       └── validation.rs
│   │
│   ├── platform/
│   │   └── windows/
│   │       ├── ip_helper.rs
│   │       ├── process_api.rs
│   │       ├── etw.rs
│   │       ├── registry.rs
│   │       ├── firewall_com.rs
│   │       ├── privacy_api.rs
│   │       └── signature_api.rs
│   │
│   ├── storage/
│   │   ├── database.rs
│   │   ├── migrations.rs
│   │   ├── repositories/
│   │   └── models/
│   │
│   └── tests/
│
└── capabilities/
    └── default.json
```

Bu strukturda `engines` biznes məntiqini, `platform/windows` isə Windows-a spesifik implementasiyanı saxlayır.

Beləliklə, gələcəkdə başqa platformaya keçmək istəsək, əsas security logic-i tamamilə yenidən yazmağa ehtiyac qalmayacaq.

# **6. Windows API Integration Specification**

Bu bölmə layihənin ən vacib texniki hissəsidir.

## **6.1 Network monitoring**

**Primary APIs:**

- `GetExtendedTcpTable`
- `GetExtendedUdpTable`
- `GetAdaptersAddresses`
- `GetIpForwardTable2` — gələcək genişləndirmə üçün

İstifadə məqsədi:

| API                  | Məlumat                     |
| -------------------- | --------------------------- |
| GetExtendedTcpTable  | TCP IPv4/IPv6 connections   |
| GetExtendedUdpTable  | UDP endpoints               |
| GetAdaptersAddresses | Network adapter məlumatları |
| GetIpForwardTable2   | Routing table               |

`GetExtendedTcpTable` vasitəsilə TCP state və PID əldə edilir.

Connection tracker snapshot-ları müqayisə edərək yeni və bağlanmış bağlantıları müəyyənləşdirir.

## **6.2 Process monitoring**

İstifadə olunacaq API-lər:

- `CreateToolhelp32Snapshot`
- `Process32FirstW`
- `Process32NextW`
- `OpenProcess`
- `QueryFullProcessImageNameW`
- `GetProcessTimes`
- `GetProcessMemoryInfo`
- `GetSystemTimes`
- `WinVerifyTrust`
- `IsWow64Process2`

Əsas məqsəd process haqqında təhlükəsiz şəkildə metadata toplamaqdır.

CPU istifadəsi üçün əvvəlki və cari system/process CPU zamanları arasındakı fərq hesablanmalıdır. Sadəcə bir dəfə `GetProcessTimes` çağırmaq CPU faizini vermir.

Digital signature yoxlaması cache edilməli və hər refresh zamanı təkrar aparılmamalıdır.

## **6.3 Event monitoring — ETW**

ETW (Event Tracing for Windows) istifadə etməklə real-time event collection nəzərdə tutulur.

Əsas event kateqoriyaları:

- Process start.
- Process stop.
- Network connection activity.
- TCP/IP events.
- Security-related events.

Windows kernel ETW provider-lərinə çıxış üçün administrator və uyğun tracing permission tələb oluna bilər. Provider-lərin event schema-ları Windows versiyasına görə dəyişə bilər.

MVP üçün vacib prinsip:

**Snapshot-based monitoring primary, ETW event-driven monitoring isə incremental enhancement olmalıdır.**

Beləliklə, ETW işləmədikdə PortLens-in əsas funksiyaları dayanmayacaq.

## **6.4 Firewall integration**

İki ayrı yanaşmanı qarışdırmamalıyıq:

**Windows Defender Firewall management**

`INetFwPolicy2` COM API və əlaqəli firewall rule interfeysləri vasitəsilə qaydaların idarə edilməsi.

İstifadə ediləcək COM interfeysləri:

- `INetFwPolicy2`
- `INetFwRules`
- `INetFwRule`

MVP üçün ən praktik variant budur.

**Windows Filtering Platform (WFP)**

WFP daha aşağı səviyyəli trafik filtering platformasıdır. Gələcəkdə daha inkişaf etmiş real-time filtering ehtiyacı yaranarsa araşdırıla bilər. MVP-də WFP callout driver yazılmayacaq.

## **6.5 Camera & Microphone monitoring**

Windows privacy məlumatları üçün aşağıdakı mənbələr araşdırılmalıdır:

- Windows Privacy settings metadata.
- AppCapabilityAccessManager ilə əlaqəli məlumatlar.
- `ConsentStore` registry metadata.
- LastUsedTimeStart və LastUsedTimeStop kimi mövcud registry dəyərləri.

Bu məlumatların availability-si Windows versiyasına və tətbiqin növünə görə dəyişir.

PortLens kamera/mikrofon istifadəsini yalnız mənbə tərəfindən təsdiqlənən səviyyədə göstərməli, monitorinq mümkün olmadıqda `Unknown` və ya `Limited visibility` statusu göstərməlidir.

## **6.6 Startup monitoring**

İzlənəcək mənbələr:

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `RunOnce`
- User Startup folder.
- Common Startup folder.
- Scheduled Tasks metadata.

Mənbələrin hər biri ayrıca adapter kimi yazılmalıdır.

## **6.7 API capability matrix**

| Modul               | API            | Admin                                  |
| ------------------- | -------------- | -------------------------------------- |
| TCP/UDP snapshot    | IP Helper      | Adətən yox                             |
| Process enumeration | Toolhelp       | Yox                                    |
| Process metadata    | Win32          | Bəzən                                  |
| CPU/RAM             | PSAPI/Win32    | Yox                                    |
| Digital signature   | WinVerifyTrust | Yox                                    |
| ETW monitoring      | ETW            | Provider-dən asılı                     |
| Firewall rules      | Firewall COM   | Dəyişiklik üçün elevation tələb olunur |
| Startup registry    | Registry API   | Mənbədən asılı                         |
| Camera metadata     | Registry/API   | Mənbədən asılı                         |

# **7. Database Design**

SQLite PortLens-in əsas persistence layer-i olacaq.

Məlumatlar lokal saxlanılacaq.

## **7.1 Database entity relationship**

\#chatgpt-mermaid-\_r_ut\_{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;fill:rgb(237, 237, 237);}@keyframes edge-animation-frame{from{stroke-dashoffset:0;}}@keyframes dash{to{stroke-dashoffset:0;}}#chatgpt-mermaid-\_r_ut\_ .edge-animation-slow{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 50s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_ut\_ .edge-animation-fast{stroke-dasharray:9,5!important;stroke-dashoffset:900;animation:dash 20s linear infinite;stroke-linecap:round;}#chatgpt-mermaid-\_r_ut\_ .error-icon{fill:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_ut\_ .error-text{fill:rgb(237, 237, 237);stroke:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_ut\_ .edge-thickness-normal{stroke-width:1px;}#chatgpt-mermaid-\_r_ut\_ .edge-thickness-thick{stroke-width:3.5px;}#chatgpt-mermaid-\_r_ut\_ .edge-pattern-solid{stroke-dasharray:0;}#chatgpt-mermaid-\_r_ut\_ .edge-thickness-invisible{stroke-width:0;fill:none;}#chatgpt-mermaid-\_r_ut\_ .edge-pattern-dashed{stroke-dasharray:3;}#chatgpt-mermaid-\_r_ut\_ .edge-pattern-dotted{stroke-dasharray:2;}#chatgpt-mermaid-\_r_ut\_ .marker{fill:rgb(175, 175, 175);stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_ut\_ .marker.cross{stroke:rgb(175, 175, 175);}#chatgpt-mermaid-\_r_ut\_ svg{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";font-size:16px;}#chatgpt-mermaid-\_r_ut\_ p{margin:0;}#chatgpt-mermaid-\_r_ut\_ .entityBox{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_ut\_ .relationshipLabelBox{fill:rgb(48, 48, 48);opacity:0.7;background-color:rgb(48, 48, 48);}#chatgpt-mermaid-\_r_ut\_ .relationshipLabelBox rect{opacity:0.5;}#chatgpt-mermaid-\_r_ut\_ .labelBkg{background-color:rgba(48, 48, 48, 0.5);}#chatgpt-mermaid-\_r_ut\_ .edgeLabel{background-color:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_ut\_ .edgeLabel .label rect{fill:rgb(0, 0, 0);}#chatgpt-mermaid-\_r_ut\_ .edgeLabel .label text{fill:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_ut\_ .edgeLabel .label{fill:rgb(31, 78, 148);font-size:14px;}#chatgpt-mermaid-\_r_ut\_ .label{font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";color:rgb(237, 237, 237);}#chatgpt-mermaid-\_r_ut\_ .edge-pattern-dashed{stroke-dasharray:8,8;}#chatgpt-mermaid-\_r_ut\_ .node rect,#chatgpt-mermaid-\_r_ut\_ .node circle,#chatgpt-mermaid-\_r_ut\_ .node ellipse,#chatgpt-mermaid-\_r_ut\_ .node polygon{fill:rgb(9, 23, 44);stroke:rgb(31, 78, 148);stroke-width:1px;}#chatgpt-mermaid-\_r_ut\_ .relationshipLine{stroke:rgb(175, 175, 175);stroke-width:1px;fill:none;}#chatgpt-mermaid-\_r_ut\_ .marker{fill:none!important;stroke:rgb(175, 175, 175)!important;stroke-width:1;}#chatgpt-mermaid-\_r_ut\_ [data-look=neo].labelBkg{background-color:rgba(48, 48, 48, 0.5);}#chatgpt-mermaid-\_r_ut\_ .node .neo-node{stroke:rgb(31, 78, 148);}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node rect,#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].cluster rect,#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node polygon{stroke:url(#chatgpt-mermaid-\_r_ut\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].swimlane.cluster rect{filter:none;}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node path{stroke:url(#chatgpt-mermaid-\_r_ut\_-gradient);stroke-width:1px;}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node .outer-path{filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node .neo-line path{stroke:rgb(31, 78, 148);filter:none;}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node circle{stroke:url(#chatgpt-mermaid-\_r_ut\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].node circle .state-start{fill:#000000;}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].icon-shape .icon{fill:url(#chatgpt-mermaid-\_r_ut\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_ut\_ [data-look="neo"].icon-shape .icon-neo path{stroke:url(#chatgpt-mermaid-\_r_ut\_-gradient);filter:drop-shadow( 1px 2px 2px rgba(185,185,185,1));}#chatgpt-mermaid-\_r_ut\_ :root{--mermaid-font-family:-apple-system-body,ui-sans-serif,-apple-system,system-ui,"Segoe UI",Helvetica,"Apple Color Emoji",Arial,sans-serif,"Segoe UI Emoji","Segoe UI Symbol";}PROCESSESintegeridPKintegerpidintegerparent_pidtextnametextexecutable_pathtextsha256integercreated_atCONNECTIONSintegeridPKintegerprocess_idFKtextprotocoltextlocal_addressintegerlocal_porttextremote_addressintegerremote_porttextstateintegerfirst_seenintegerlast_seenPROCESS_EVENTSintegeridPKintegerpidtextevent_typeintegeroccurred_atSECURITY_EVENTSintegeridPKintegerprocess_idFKtextrule_idtextseveritytextexplanationintegeroccurred_atSIGNATURE_CACHEintegeridPKintegerprocess_idFKtextstatustextpublisherSTARTUP_ITEMSintegeridPKtextnametextsourcetextexecutable_pathintegerlast_seenFIREWALL_RULESintegeridPKtextwindows_rule_nametextactiontextexecutable_pathintegercreated_atownsgeneratesassociatedhasreferencestriggersrelates_to

## **7.2 SQL schema**

Aşağıdakı schema ilkin MVP üçün nəzərdə tutulub. Production implementasiyada migrations və index-lər məcburidir.

```

PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE processes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER NOT NULL,
    parent_pid INTEGER,
    name TEXT NOT NULL,
    executable_path TEXT,
    sha256 TEXT,
    signature_status TEXT,
    publisher TEXT,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    exited_at INTEGER,
    UNIQUE(pid, created_at)
);

CREATE INDEX idx_process_pid
ON processes(pid);

CREATE TABLE connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id INTEGER REFERENCES processes(id),
    protocol TEXT NOT NULL,
    local_address TEXT,
    local_port INTEGER,
    remote_address TEXT,
    remote_port INTEGER,
    state TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    closed_at INTEGER
);

CREATE INDEX idx_connection_process
ON connections(process_id);

CREATE INDEX idx_connection_time
ON connections(first_seen);

CREATE INDEX idx_connection_remote
ON connections(remote_address);

CREATE TABLE process_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pid INTEGER NOT NULL,
    process_created_at INTEGER,
    event_type TEXT NOT NULL,
    details_json TEXT,
    occurred_at INTEGER NOT NULL
);

CREATE TABLE security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    process_id INTEGER REFERENCES processes(id),
    connection_id INTEGER REFERENCES connections(id),
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    explanation TEXT,
    evidence_json TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    occurred_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE INDEX idx_security_severity
ON security_events(severity);

CREATE TABLE startup_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    name TEXT NOT NULL,
    executable_path TEXT,
    arguments TEXT,
    publisher TEXT,
    signature_status TEXT,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    is_present INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE firewall_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    windows_rule_name TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    executable_path TEXT,
    protocol TEXT,
    local_port TEXT,
    remote_address TEXT,
    direction TEXT NOT NULL,
    action TEXT NOT NULL,
    profile INTEGER,
    enabled INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE signature_cache (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    file_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    publisher TEXT,
    checked_at INTEGER NOT NULL,
    UNIQUE(file_path, file_hash)
);

CREATE TABLE app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at INTEGER NOT NULL
);

```

### **Database engineering rules**

1. All timestamps must be stored as UTC Unix milliseconds or another consistently defined UTC format.
2. IPv4 and IPv6 values must support canonical representation.
3. Process identity must include PID and creation time.
4. Connection snapshots must be deduplicated.
5. Closed connections must not be deleted immediately.
6. Signature cache must be invalidated when file hash changes.
7. Database migrations must be versioned.
8. Retention cleanup must run in batches.
9. Database backups must be created before destructive migrations.
10. WAL checkpointing must be managed.

**Vacib əlavə:** `connections` cədvəli hər refresh-də yeni record yaratmamalıdır. Aktiv connection-lar üçün stable fingerprint yaradılmalı, ilk görünmə və son görünmə vaxtları yenilənməlidir.

# **8. UI/UX Specification**

## **8.1 Visual direction**

PortLens üçün aşağıdakı design language təklif edirəm:

- Dark-first interface.
- Professional security dashboard.
- Minimal neon accents.
- High-density data tables.
- Monospace font yalnız texniki məlumatlarda.
- Sidebar navigation.
- Command palette.
- Context menus.
- Keyboard shortcuts.
- Light mode gələcəkdə əlavə oluna bilər.

Təklif edilən rəng sistemi:

| Token      | Color     |
| ---------- | --------- |
| Background | `#0B1020` |
| Sidebar    | `#10182A` |
| Surface    | `#151F32` |
| Primary    | `#38BDF8` |
| Success    | `#34D399` |
| Warning    | `#FBBF24` |
| Danger     | `#F87171` |
| Text       | `#E5EDF7` |
| Muted      | `#94A3B8` |

## **8.2 Navigation structure**

**PortLens**

System Intelligence

Protected

**OVERVIEW**

Dashboard

Activity Timeline

Security Center

**MONITORING**

Network Monitor

Port Manager

Processes

Privacy Monitor

**CONTROL**

Firewall Manager

Settings

Local monitoring engine active

## **8.3 Required screens**

| Screen            | Əsas komponentlər                             |
| ----------------- | --------------------------------------------- |
| Dashboard         | KPI cards, charts, events, activity           |
| Network Monitor   | Connection table, filters, detail panel       |
| Port Manager      | Port table, PID mapping, actions              |
| Process Explorer  | Process tree, metadata, resource metrics      |
| Process Details   | Signature, connections, history, parent       |
| Privacy Monitor   | Camera, microphone, startup, background       |
| Security Center   | Alerts, severity, evidence, recommendations   |
| Firewall Manager  | Rules, rule creation wizard, rule status      |
| Activity Timeline | Chronological events, filtering               |
| Settings          | General, monitoring, retention, notifications |

## **8.4 Network Monitor — Table specification**

| Column          | Description                  |
| --------------- | ---------------------------- |
| Process         | Application name             |
| PID             | Process ID                   |
| Protocol        | TCP / UDP                    |
| Local Endpoint  | Local IP:Port                |
| Remote Endpoint | Remote IP:Port               |
| State           | Connection state             |
| Direction       | Inbound / Outbound / Unknown |
| First Seen      | Timestamp                    |
| Risk            | Heuristic assessment         |

Table funksiyaları:

- Search.
- Multi-column sorting.
- Pagination və ya virtual scrolling.
- Column visibility.
- Saved filters.
- Export CSV.
- Context menu.
- Auto-refresh pause/resume.

## **8.5 Process Details — Detail panel**

İstifadəçi process seçdikdə sağ panel açılmalıdır.

[Endpoint Detection and Response (EDR) for cyber security | ESET](https://images.openai.com/static-rsc-4/C8DZfznB2JceIIJpI4XTdlikfA_ve9DHhiK3dSZJ66iq6b6kxxgYl6d-Ujo703B0kfBvLFhbxvqtRHMgNJdRw5FVxXx__Ss5gIpvTMplXWbwfLDAgnrARY0lI8h5dApKKFNyJwfxw0TgF-Ja9Jojg5ZYTlb-7kkTaAYH-uRH1Ys?purpose=inline)

[eset.com](https://www.eset.com/ph/business/endpoint-security/enterprise-inspector/?utm_source=chatgpt.com)

Panel daxilində:

**Overview**

- Name.
- PID.
- Status.
- Parent.
- Creation time.

**Executable**

- Full path.
- SHA-256.
- Signature.
- Publisher.

**Resources**

- CPU.
- Memory.
- Handles, yalnız ölçmə və performans imkanları uyğun olduqda.

**Network**

- Active connections.
- Listening ports.
- Remote endpoints.

**Security**

- Associated alerts.
- Risk explanation.
- Available actions.

## **8.6 Interaction design**

Əsas UX qaydaları:

- Heç bir təhlükəli əməliyyat bir kliklə təsdiqsiz icra edilməməlidir.
- Connection seçildikdə sağ detail panel açılmalıdır.
- Process üzərində sağ klik context menu açmalıdır.
- Firewall qaydası yaradılarkən confirmation modal göstərilməlidir.
- Administrator tələb olunan əməliyyatın səbəbi aydın izah edilməlidir.
- Monitoring unavailable olduqda boş ekran yox, səbəb və mümkün həll göstərilməlidir.

# **9. Security Model**

PortLens özü təhlükəsizlik məhsulu olduğuna görə onun özünün təhlükəsizliyi xüsusi əhəmiyyət daşıyır.

## **9.1 Least privilege**

Default application standard user permission ilə işləməlidir.

Administrator tələb edən əməliyyatlar ayrıca elevation mexanizmi ilə həyata keçirilməlidir.

Məsələn:

| Operation                       | Permission    |
| ------------------------------- | ------------- |
| View TCP/UDP connections        | Standard      |
| Process enumeration             | Standard      |
| Read basic process metadata     | Standard      |
| Verify signatures               | Standard      |
| Read accessible startup entries | Standard      |
| Change firewall rules           | Elevated      |
| Access restricted ETW providers | Depends       |
| Terminate protected process     | May be denied |

## **9.2 Privilege separation**

Mən ilkin versiyada Windows service yaratmağı məcburi etməzdim.

Daha sadə və təhlükəsiz model:

- Normal user-mode desktop application.
- Elevated operation üçün ayrıca, qısaömürlü helper.
- Helper yalnız whitelist edilmiş əməliyyatları qəbul etməlidir.
- Arbitrary command execution olmamalıdır.
- IPC request-ləri validate edilməlidir.
- Helper yalnız PortLens-in yaratdığı firewall rule-ları idarə etməlidir.

Helper üçün named pipe istifadə edilərsə, ACL, client identity və request authorization yoxlanılmalıdır.

## **9.3 Tauri security**

- Tauri capability sistemi minimum permission ilə konfiqurasiya edilməlidir.
- Shell plugin default olaraq açıq olmamalıdır.
- Arbitrary command execution qadağan edilməlidir.
- Frontend yalnız allowlisted Tauri command-ları çağırmalıdır.
- CSP aktiv olmalıdır.
- Remote content webview-ə yüklənməməlidir.
- IPC input validation Rust tərəfində aparılmalıdır.
- Dependency audit və lockfile yoxlamaları release prosesinə daxil edilməlidir.

## **9.4 Firewall safety**

Firewall dəyişiklikləri üçün xüsusi safety policy:

1. Mövcud firewall profile statusunu oxu.
2. İstifadəçiyə təsirini izah et.
3. Təsdiq al.
4. Unique PortLens rule name yarat.
5. Əməliyyatı icra et.
6. Windows-dan nəticəni yenidən oxu.
7. DB-də qeyd et.
8. Uğursuzluq olarsa səbəbi göstər.

PortLens-in özünü internetdən bloklamaq və ya istifadəçinin mövcud təhlükəsizlik qaydalarını pozmaq kimi əməliyyatlar ayrıca qorunmalıdır.

## **9.5 Risk scoring model**

Risk score deterministik olmalıdır.

Nümunə model:

| Signal                                  | Weight               |
| --------------------------------------- | -------------------- |
| Unsigned executable                     | +15                  |
| Unexpected startup entry                | +20                  |
| New listening port                      | +15                  |
| Unusual remote connection pattern       | +10                  |
| Executable in unusual writable location | +20                  |
| Verified publisher                      | Contextual reduction |

Score 0–100 aralığında normallaşdırıla bilər.

| Score  | Label         |
| ------ | ------------- |
| 0–19   | Informational |
| 20–39  | Low           |
| 40–59  | Medium        |
| 60–79  | High          |
| 80–100 | Critical      |

Bu scoring sistemi ilkin heuristik prioritetləndirmədir. Məlum olmayan və ya imzasız proqram avtomatik malware sayılmamalıdır. Verified signature də proqramın təhlükəsiz olduğunu sübut etmir.

# **10. Error Handling & Observability**

PortLens bütün sistem xətalarını istifadəçiyə başa düşülən şəkildə təqdim etməlidir.

Error kateqoriyaları:

```
PL-NET-001  Network table unavailable
PL-NET-002  Connection metadata incomplete
PL-PROC-001 Process access denied
PL-PROC-002 Process exited during inspection
PL-PRIV-001 Privacy metadata unavailable
PL-FW-001   Firewall access denied
PL-FW-002   Firewall rule creation failed
PL-DB-001   Database unavailable
PL-ETW-001  ETW provider unavailable
PL-SYS-001  Unsupported Windows environment
```

Daxili log-lar:

- Timestamp.
- Module.
- Severity.
- Error code.
- Operation.
- Sanitized context.

Sensitive data default olaraq log-lara daxil edilməməlidir.

# **11. Testing Strategy**

## **11.1 Unit tests**

- Connection fingerprint generation.
- PID + creation time matching.
- IP address parsing.
- Port filtering.
- Risk scoring.
- Signature cache invalidation.
- Database migrations.
- Firewall rule validation.
- Event deduplication.

## **11.2 Integration tests**

- TCP listener yaradılması.
- UDP socket yaradılması.
- Test process-in connection yaratması.
- Process start/stop detection.
- Digital signature verification.
- Firewall rule create/read/delete.
- Registry startup entry detection.
- ETW availability və event parsing.

## **11.3 Manual Windows tests**

Test ssenariləri:

1. Chrome aç və connection-ları yoxla.
2. Node.js serverini 3000 portunda başladaraq PortLens-də tap.
3. MongoDB işlədikdə 27017 portunu yoxla.
4. Serveri bağla və portun siyahıdan çıxmasını yoxla.
5. Unsigned test executable yarat və signature statusunu yoxla.
6. Startup entry əlavə et və aşkarlanmasını yoxla.
7. Firewall ilə test executable-in bağlantısını blokla.
8. Administrator permission olmadan firewall əməliyyatını sına.
9. Kompüteri restart et və event tarixçəsini yoxla.
10. Yüksək sayda connection olduqda UI performansını ölç.

Testlər real sistem təhlükəsizliyini pozmadan, ayrıca test executable və lokal loopback bağlantıları ilə aparılmalıdır.

# **12. Claude Code Implementation PRD**

Bu hissə Claude Code üçün əsas implementasiya sənədidir.

Tövsiyəm: Claude-a bütün layihəni bir dəfəyə yazdırmaq əvəzinə, əvvəlcə arxitekturanı qurmaq, sonra hər modulu mərhələli implementasiya etmək.

Aşağıdakı prompt-u layihənin root qovluğunda Claude Code-a təqdim etmək olar.

**PortLens — Master Implementation Prompt**

Claude Code · Project initialization

Ready

Prompt ingilis dilindədir ki, texniki tələblər və implementasiya qaydaları daha dəqiq ifadə olunsun.

&#x20; Copy master prompt&#x20;

## **12.1 Implementation mərhələləri**

| Phase | İş                       | Nəticə                     |
| ----- | ------------------------ | -------------------------- |
| 01    | Bootstrap + Architecture | İşlək desktop shell        |
| 02    | Process Engine           | Real process explorer      |
| 03    | Network Engine           | Real TCP/UDP monitor       |
| 04    | Process Intelligence     | Signature + CPU/RAM        |
| 05    | Event Engine             | Real-time timeline         |
| 06    | Privacy Engine           | Startup + privacy metadata |
| 07    | Security Engine          | Detection + alerts         |
| 08    | Firewall Engine          | User-approved blocking     |
| 09    | UI Integration           | Tam işlək məhsul           |
| 10    | QA + Release             | Installer və release       |

### **Phase 01 — Foundation**

Claude Code-dan tələb et:

- Tauri 2 project initialization.
- React + TypeScript setup.
- Rust module architecture.
- Tailwind CSS və ya seçilmiş styling system.
- Zustand setup.
- SQLite migrations.
- Sidebar və navigation.
- Dark theme design system.
- Tauri IPC architecture.
- Initial Windows build.

**Acceptance criteria:** Application Windows-da açılır, navigation işləyir, SQLite database yaranır və Rust command-ları React-dən çağırıla bilir.

### **Phase 02 — Process Engine**

- Process enumeration.
- PID və parent PID.
- Executable path.
- Process creation time.
- CPU və RAM metrics.
- Process detail panel.
- Process lifecycle events.

**Acceptance criteria:** Task Manager-də görünən normal proseslər PortLens-də də görünür. Permission tələb edən məlumatlar düzgün işarələnir.

### **Phase 03 — Network Engine**

- TCP IPv4/IPv6.
- UDP IPv4/IPv6.
- PID mapping.
- Listening ports.
- Connection state.
- Connection fingerprint.
- Snapshot comparison.
- Real-time table.

**Acceptance criteria:** Lokal Node.js serveri başladıldıqda PortLens onun PID-sini və listening portunu düzgün göstərir.

### **Phase 04 — Process Intelligence**

- SHA-256 calculation.
- Authenticode verification.
- Publisher metadata.
- Signature caching.
- Process resource metrics.
- Associated connections.

**Acceptance criteria:** Signed və unsigned test executable-lər düzgün fərqləndirilir. Fayl dəyişdikdə əvvəlki signature cache istifadə edilmir.

### **Phase 05 — Event Engine**

- ETW provider discovery.
- Process lifecycle events.
- Network event collection.
- Snapshot fallback.
- Event deduplication.
- Activity timeline.

**Acceptance criteria:** Process və connection dəyişiklikləri tarixçədə görünür. ETW əlçatan olmadıqda snapshot monitorinqi işləməyə davam edir.

### **Phase 06 — Privacy Engine**

- Startup registry monitoring.
- Startup folder monitoring.
- Scheduled Tasks metadata.
- Camera metadata adapter.
- Microphone metadata adapter.
- Permission status indicators.

**Acceptance criteria:** Mövcud olmayan məlumatlar uydurulmur. Hər mənbə öz availability statusunu göstərir.

### **Phase 07 — Security Engine**

- Rule engine.
- Event correlation.
- Risk scoring.
- Security Center.
- Explain This Connection.
- Alert history.

**Acceptance criteria:** Test ssenariləri ilə qaydaların işlədiyi sübut edilir. Hər alert öz evidence məlumatına malikdir.

### **Phase 08 — Firewall Engine**

- Firewall status.
- Rule enumeration.
- Create block rule.
- Remove owned rule.
- Enable/disable owned rule.
- Elevated helper.
- Confirmation dialog.
- Verification after operation.

**Acceptance criteria:** İstifadəçi təsdiqi olmadan firewall dəyişikliyi baş vermir. PortLens yalnız öz qaydalarını idarə edir.

### **Phase 09 — Full integration**

- Bütün ekranların inteqrasiyası.
- Dashboard real məlumatları.
- Search və filters.
- CSV export.
- Notifications.
- System tray.
- Configurable refresh intervals.
- Retention management.

### **Phase 10 — Production readiness**

- Windows 11 clean install tests.
- Windows 10 compatibility tests.
- Performance profiling.
- Database recovery tests.
- Installer.
- Code signing hazırlığı.
- Release notes.
- User documentation.
- GitHub release.

# **13. Repository və development conventions**

Təklif edilən root struktur:

```
PortLens/
├── src/
│   ├── app/
│   ├── components/
│   │   ├── layout/
│   │   ├── dashboard/
│   │   ├── network/
│   │   ├── processes/
│   │   ├── security/
│   │   └── shared/
│   ├── features/
│   │   ├── dashboard/
│   │   ├── network/
│   │   ├── ports/
│   │   ├── processes/
│   │   ├── privacy/
│   │   ├── security/
│   │   ├── firewall/
│   │   └── timeline/
│   ├── hooks/
│   ├── lib/
│   ├── stores/
│   ├── types/
│   └── styles/
│
├── src-tauri/
│   ├── src/
│   ├── capabilities/
│   ├── migrations/
│   ├── tests/
│   └── Cargo.toml
│
├── docs/
│   ├── ARCHITECTURE.md
│   ├── API.md
│   ├── DATABASE.md
│   ├── SECURITY.md
│   ├── WINDOWS_APIS.md
│   ├── TESTING.md
│   └── ROADMAP.md
│
├── scripts/
├── tests/
├── README.md
├── CONTRIBUTING.md
├── LICENSE
└── package.json
```

### **Coding conventions**

- Feature-based React architecture.
- Zustand yalnız shared state üçün.
- React component-lərində Windows API logic olmamalıdır.
- Rust service-lər öz məsuliyyət sahələrindən kənara çıxmamalıdır.
- DTO və domain model-lər ayrılmalıdır.
- Error handling üçün typed error structure istifadə edilməlidir.
- Bütün Windows API çağırışları test edilə bilən adapter-lərdə saxlanılmalıdır.
- UI-da mock data yalnız development/demo mode-da işləməlidir.
- Production build-də demo data görünməməlidir.

# **14. Monetization & Product Roadmap**

Mən PortLens-i əvvəlcə pulsuz və real dəyər yaradan məhsul kimi yayımlamağı məsləhət görərdim.

| Feature                | Free   | Pro |
| ---------------------- | ------ | --- |
| Live Network Monitor   | ✓      | ✓   |
| Port Manager           | ✓      | ✓   |
| Process Explorer       | ✓      | ✓   |
| Basic Privacy Monitor  | ✓      | ✓   |
| Basic Security Alerts  | ✓      | ✓   |
| Firewall Management    | ✓      | ✓   |
| Advanced History       | Məhdud | ✓   |
| Advanced Analytics     | —      | ✓   |
| Custom Detection Rules | —      | ✓   |
| Extended Export        | —      | ✓   |
| Advanced Reports       | —      | ✓   |

Pro funksiyalarını MVP-də süni şəkildə məhdudlaşdırmaq lazım deyil. Əvvəlcə məhsulun faydalılığı və istifadəçi etibarı formalaşmalıdır.

# **15. MVP Definition of Done**

PortLens-in ilk versiyası hazır hesab olunması üçün:

**Release checklist**

0/15

Windows 11 x64-də stabil açılır və işləyir

Real TCP/UDP məlumatlarını göstərir

Port → PID → Process mapping işləyir

Process path, CPU və RAM məlumatları əldə edilir

Digital signature statusu yoxlanılır

Startup monitorinqi işləyir

Privacy metadata məhdudiyyətləri düzgün göstərilir

Security rules real event-lər əsasında işləyir

Activity Timeline məlumatları SQLite-da saxlayır

Firewall əməliyyatları istifadəçi təsdiqi tələb edir

PortLens yalnız öz yaratdığı firewall qaydalarını idarə edir

Permission və API xətaları düzgün göstərilir

Database migration və recovery testləri keçir

Windows installer uğurla qurulur və silinir

Əsas modulların unit və integration testləri mövcuddur

Reset checklist

# **16. Mənim yekun məhsul tövsiyəm**

PortLens üçün ən vacib qərarımız bu olmalıdır:

**Məlumat toplamaq yox, məlumatları bir-biri ilə əlaqələndirmək.**

Məsələn, adi proqram belə deyir:

`node.exe — Port 3000 — Listening`

PortLens isə belə deməlidir:

- `node.exe` hansı layihədən başladılıb?
- Hansı PID ilə işləyir?
- Hansı parent process onu başladıb?
- Hansı portu dinləyir?
- Hansı xarici IP-lərlə əlaqəsi var?
- Digital signature statusu nədir?
- Bu proses əvvəllər də həmin portu istifadə edib?
- İstifadəçi bu prosesin internet bağlantısını bloklamaq istəyirmi?

Bu, məhsulun əsas üstünlüyü ola bilər.

[Under the Hood. Group-IB Managed XDR | Group-IB Blog](https://images.openai.com/static-rsc-4/dvX9qo4Rehz7Al-CPDRmGX4pT4K22rnWrqnQ7H3k-7Cn1FFjVVgSUzsd6PQNfy66DWsOt2EJSpKQmwbLl6v8IeUvUw3EGFv9UWncvo3JfkGXR0ujCbauyoFNTS3sVIS71L2d52-U-GJNyFqFLMWXOs4iQDMcIk-Z68tgZ9Cnmbo?purpose=inline)

[group-ib.com](https://www.group-ib.com/blog/managed-xdr/?utm_source=chatgpt.com)

# **PortLens**

**See everything. Understand everything. Control what matters.**

Local-first

Privacy-focused

Windows native integration

Open-source potential

**İlk release üçün tövsiyəm**

1. Windows 11 x64.
2. Tauri 2 + React + Rust.
3. Standard-user monitoring.
4. TCP/UDP + Process Intelligence.
5. Security Timeline.
6. User-approved Firewall Control.
7. Local SQLite storage.

**Bir mühüm son qeyd:** PortLens-in ilkin versiyasında kernel driver, packet interception və AI əlavə etməzdim. Əvvəlcə Windows-un rəsmi API-ləri ilə etibarlı, dəqiq və sürətli monitoring məhsulu yaradaq. Bu, həm texniki riski azaldar, həm də sonradan daha dərin security imkanları əlavə etməyə imkan verər.

Rəsmi texniki sənədlər:

- [Windows IP Helper API](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/?utm_source=chatgpt.com)
- [Event Tracing for Windows](https://learn.microsoft.com/en-us/windows/win32/etw/event-tracing-portal?utm_source=chatgpt.com)
- [Windows Firewall API](https://learn.microsoft.com/en-us/windows/win32/api/netfw/?utm_source=chatgpt.com)
- [Tauri 2 Documentation](https://v2.tauri.app/?utm_source=chatgpt.com)
- [Rust Windows bindings](https://github.com/microsoft/windows-rs?utm_source=chatgpt.com)

Mənim fikrimcə, PortLens düzgün icra olunsa, sadəcə şəxsi utility deyil, GitHub-da açıq mənbə kimi yayımlana və gələcəkdə kommersiya məhsuluna çevrilə biləcək ciddi Windows application layihəsidir.