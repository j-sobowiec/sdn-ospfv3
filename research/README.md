# Badania walidacyjne i wydajnościowe

Badania wykonano 22 grudnia 2026 r. na wersji implementacji [`96b9d97d45f116666ec04b205b50bc7dadbd0e98`](https://github.com/j-sobowiec/sdn-ospfv3/commit/96b9d97d45f116666ec04b205b50bc7dadbd0e98). Gałąź [`thesis-tested`](https://github.com/j-sobowiec/sdn-ospfv3/tree/thesis-tested) zachowuje stan tej wersji. Scenariusze i testy deweloperskie z wcześniejszych etapów projektu nie stanowią wyników tych badań.

Środowisko: Ubuntu, Containernet, Docker, FRRouting, Open vSwitch i Ryu; jedna instancja sterownika, dwa OVS, trzy rutery i trzy hosty. Instrukcja uruchomienia znajduje się w [README](../README.md).

## Badania walidacyjne

| Test | Metodyka i kryterium poprawności |
|---|---|
| W1 – sąsiedztwo | Przechwycenie OSPFv3 na interfejsach `s1-eth1` i `s2-eth1` od uruchamiania topologii; analiza Hello, DBD, LSR, LSU, LSAck. Potwierdzenie i ponowna kontrola stanu Full obu sąsiedztw w R1 i R2. |
| W2 – LSA i prefiksy | Analiza Router-LSA, Link-LSA i Intra-Area-Prefix-LSA w pliku z W1. Sprawdzenie odpowiednich baz LSDB oraz tras do obu prefiksów LAN SDN w R1, R2 i R3. Obliczanie tras jest zadaniem FRRouting. |
| W3 – NDP i IPv6 | Odczyt liczników OpenFlow, usunięcie wybranych wpisów NDP i przechwycenie NS/NA; po pięć zapytań Echo między h1–h2, h1–h3 i h2–h3; ponowna kontrola liczników i tablic sąsiadów. Odpowiedź Echo Reply od samej logicznej bramy nie jest kryterium poprawności. |
| W4a – OpenFlow | Odłączenie S1 od sterownika, kontrola stanu obu sąsiedztw i komunikacji, przywrócenie połączenia S1. Weryfikacja ponownej instalacji reguł i odzyskania komunikacji. |
| W4b – Dead Interval | Włączenie trybu pasywnego OSPFv3 na r1-eth2 bez odłączania OpenFlow. Weryfikacja wygaśnięcia sąsiedztwa przez sterownik, zachowania sąsiedztwa S2, a następnie przywrócenie aktywnego OSPFv3 i komunikacji. |

Do analiz użyto Wiresharka (filtr przechwytywania `ip6 proto 89` w badaniach OSPFv3), logów Ryu, poleceń `vtysh`, `ovs-ofctl`, `ovs-vsctl`, `ip -6 neigh` i `ping -6`. Próby przygotowawcze, w tym nieskuteczna próba filtrowania OSPFv3 za pomocą tc, nie są częścią wyników właściwych badań.

Scenariusz W4a wykonano poleceniem `sh ovs-vsctl del-controller s1` w konsoli Containernet; przywrócenie połączenia: `sh ovs-vsctl set-controller s1 tcp:127.0.0.1:6653`. W4b polegał na konfiguracji `ipv6 ospf6 passive` na r1-eth2 poprzez vtysh, a przywrócenie na `no ipv6 ospf6 passive`. Polecenia dotyczą wyłącznie izolowanego środowiska laboratoryjnego.

## Badania wydajnościowe

### P1 – wykorzystanie zasobów sterownika

Próbkowanie CPU i RSS procesu Python uruchamiającego Ryu wykonano za pomocą `pidstat` co sekundę. Zdarzenia w logach sterownika posłużyły do wydzielenia przedziałów czasowych podczas jednej sesji pomiarowej. CPU podano jako procent wykorzystania jednego logicznego procesora (bez normalizacji do wszystkich CPU), RSS w MiB. Przedziały mają różną długość, a wyniki mają charakter opisowy. Dane zbiorcze: [resources_summary.csv](results/resources_summary.csv). Wartości średnie są zaokrąglone.

### P2 – czasy nawiązywania i odtwarzania sąsiedztwa

Wykonano pięć ponownych uruchomień kompletnego środowiska (w każdym zmierzono S1–R1 i S2–R2) oraz dziesięć prób odtworzenia S1–R1 przy zachowaniu S2–R2. Odtwarzanie wywołano przez przełączenie r1-eth2 w tryb pasywny OSPFv3 na około 45 s, potwierdzenie zresetowania sąsiedztwa i przywrócenie aktywnego interfejsu OSPFv3.

Zestawienie [adjacency_times.csv](results/adjacency_times.csv) zawiera pomiary:

- `hello_to_sync_s`: od zalogowania odkrycia sąsiada do wpisu `LSDB synchronized` w aplikacji;
- `hello_to_observed_full_s`: od odkrycia sąsiada do końca pierwszego zapytania monitorującego, w którym FRRouting zgłosił Full;
- `dbd_to_sync_ms`: od zalogowania rozpoczęcia wymiany DBD do `LSDB synchronized` (obejmuje też dalsze etapy synchronizacji).

Monitor odpytywał FRRouting co około 250 ms przez `show ipv6 ospf6 neighbor json`. Czas zauważenia Full zawiera opóźnienie próbkowania i wykonania zapytania, dlatego nie jest dokładnym znacznikiem przejścia stanu. Dwa pomiary z jednego uruchomienia topologii nie są niezależnymi uruchomieniami.

## Materiały źródłowe i odtwarzalność

CSV zawierają opracowane wartości z rzeczywistych pomiarów, a nie pełne logi ani przechwycone pakiety. Surowe pliki PCAPNG, logi Ryu i pidstat oraz zapisy monitorowania FRRouting zachowano osobno w dokumentacji badań. Skrypty użyte do automatyzacji (`monitor_full.py`, `cold_start.py`, `recovery.py`) i konfiguracja logowania powstały poza pierwotnym repozytorium; nie są jeszcze dołączone do tej wersji repozytorium.

Ograniczenia: stała topologia, jedna instancja Ryu, dwa sąsiedztwa, jedna sesja pomiaru zasobów i niewielka liczba powtórzeń czasów. Wyniki nie stanowią pomiaru skalowalności ani dowodu pełnej zgodności z protokołem OSPFv3.
