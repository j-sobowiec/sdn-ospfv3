# SDN–OSPFv3

Autorska aplikacja sterownika Ryu (OpenFlow 1.3) umożliwiająca integrację dwóch sieci IPv6 zarządzanych przez SDN z klasycznymi ruterami FRRouting. Projekt stanowi demonstrator opracowany na potrzeby pracy inżynierskiej.

Jedna instancja sterownika obsługuje dwa niezależne sąsiedztwa OSPFv3: S1–R1 oraz S2–R2. FRRouting działa w ruterach R1, R2 i R3; sterownik generuje lokalne rozgłoszenia LSA, realizuje wybrane mechanizmy NDP i instaluje statyczne reguły przekazywania IPv6. Nie posiada pełnej LSDB ani nie wykonuje algorytmu SPF.

## Struktura repozytorium

| Plik lub katalog | Przeznaczenie |
|---|---|
| `controller.py` | Obsługa OpenFlow, dwóch instancji Peer, NDP i reguł przekazywania IPv6 |
| `peer.py` | Obsługa jednego sąsiedztwa OSPFv3, komunikatów i mechanizmów czasowych |
| `packets.py` | Kodowanie i walidacja komunikatów OSPFv3 oraz generowanie lokalnych LSA |
| `config.py` | Parametry protokołu, adresacja i konfiguracja obu logicznych ruterów SDN |
| `topology.py` | Budowa topologii i konfiguracja FRRouting w Containernet |
| `run_ryu.py` | Uruchamianie Ryu z Eventlet |
| [docs/](docs/ARCHITEKTURA.md) | Opis architektury i schemat topologii |
| [research/](research/README.md) | Metodyka wykonanych badań oraz opracowane dane pomiarowe |

## Topologia

![Topologia S1/H1, S2/H2 i R3/H3](docs/topologia_sdn_ospfv3.png)

| Przełącznik | Sąsiad FRR | Router ID logicznego rutera SDN | Prefiks LAN | Prefiks tranzytowy |
|---|---|---|---|---|
| S1 (DPID 1) | R1 | `10.10.10.10` | `2001:db8:1::/64` | `2001:db8:10::/64` |
| S2 (DPID 2) | R2 | `11.11.11.11` | `2001:db8:2::/64` | `2001:db8:20::/64` |

Port 1 każdego OVS prowadzi do rutera FRRouting, a port 2 do hosta. R1, R2 i R3 tworzą trójkąt połączeń point-to-point. Host h3 jest podłączony do R3 w sieci `2001:db8:3::/64`. Każdy z hostów h1, h2 i h3 ma adres kończący się na `::100`.

## Uruchomienie

Wymagane środowisko: Ubuntu, Python 3, Ryu z Eventlet, Scapy, Containernet, Docker, Open vSwitch (OpenFlow 1.3) i obraz FRRouting z demonem `ospf6d`. Repozytorium nie instaluje samodzielnie zależności. Domyślny obraz to `frrouting/frr:latest`; zmienna środowiskowa `FRR_IMAGE` pozwala wskazać konkretny obraz.

W terminalu 1, z katalogu repozytorium, aktywuj przygotowane wcześniej środowisko Ryu (dostosuj ścieżkę):

```bash
source ~/ryu-env/bin/activate
python3 run_ryu.py --ofp-tcp-listen-port 6653 controller.py
```

W terminalu 2, z katalogu repozytorium:

```bash
sudo python3 topology.py
```

Po uruchomieniu topologii dostępna jest konsola `containernet>`. Zakończ ją poleceniem `exit`, a następnie zatrzymaj sterownik przez Ctrl+C. Nie należy uruchamiać jednocześnie kilku instancji tej samej topologii.

Logi sterownika rozróżniają zdarzenia S1 i S2. Komunikat `LSDB synchronized` opisuje zakończenie odpowiedniego etapu po stronie aplikacji, a nie potwierdzony stan Full FRRouting. Stan Full należy sprawdzić w ruterze przez `show ipv6 ospf6 neighbor`.

## Badania

Przeprowadzono testy walidacyjne W1–W4 oraz wydajnościowe P1–P2 zgodnie z [metodyką badań](research/README.md). Kod właściwej implementacji wykorzystany w eksperymentach pochodzi z commitu [`96b9d97`](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98), zachowanego także na gałęzi [`thesis-tested`](https://github.com/j-sobowiec/sdn-ospfv3/tree/thesis-tested). Wcześniejsze, nieaktualne scenariusze i testy deweloperskie pozostają w tej wersji i historii Git; nie są podstawą wyników badań pracy.

## Zakres rozwiązania

- Dwa skonfigurowane sąsiedztwa w jednym obszarze OSPFv3 na łączach point-to-point.
- Obsługa Hello, DBD, LSR, LSU, LSAck, lokalnych Router-LSA, Link-LSA i Intra-Area-Prefix-LSA, mechanizmów czasowych i retransmisji.
- Negocjacja DBD zakłada rolę Master po stronie sterownika.
- Statyczne reguły OpenFlow 1.3 i odpowiedzi NA na wybrane zapytania NS.
- Brak pełnej LSDB i algorytmu SPF po stronie sterownika. Obliczanie tras realizują rutery FRRouting.
- Rozwiązanie nie jest uniwersalną implementacją rutera OSPFv3; zakres badań dotyczy opisanej topologii.
