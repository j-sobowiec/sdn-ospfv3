# Architektura

## Podział odpowiedzialności

1. `topology.py` uruchamia w Containernet rutery FRRouting R1–R2–R3 połączone w trójkąt, dwa przełączniki OVS oraz hosty h1, h2, h3. S1 łączy R1 z h1, S2 łączy R2 z h2, a R3 jest bramą h3 przez pasywny interfejs OSPFv3 `r3-eth2`. Tranzyty SDN–FRR to `2001:db8:10::/64` i `2001:db8:20::/64`, a sieć R3–h3 to `2001:db8:3::/64`.
2. `controller.py` utrzymuje mapy `datapaths[dpid]` oraz `peers[dpid]` w jednym procesie Ryu. DPID i port pozwalają przypisać PacketIn do odpowiedniego przełącznika. PacketOut i FlowMod trafiają do właściwego OVS. Utrata połączenia S1 usuwa jego datapath; ponowne połączenie resetuje jego Peer i powoduje ponowną instalację reguł. Stan drugiego Peer pozostaje niezależny.
3. `peer.py` obsługuje jedno sąsiedztwo na instancję: S1–R1 i S2–R2 w obszarze `0.0.0.0`. Zawiera obsługę komunikatów Hello, DBD, LSR, LSU, LSAck oraz mechanizmów czasowych. Parametry w `config.py`: Hello 10 s, Dead Interval 40 s, retransmisja 5 s i odświeżanie LSA 1800 s.
4. `packets.py` koduje i weryfikuje komunikaty OSPFv3 przy użyciu Scapy oraz generuje Router-LSA, Link-LSA i Intra-Area-Prefix-LSA. Konfiguracja w `config.SWITCHES` określa odrębne Router ID (`10.10.10.10`, `11.11.11.11`), adresy MAC, Interface ID i prefiksy.
5. FRRouting (`ospf6d`) w R1, R2 i R3 przechowuje LSDB i oblicza trasy algorytmem SPF. Ryu nie uruchamia FRRouting ani nie oblicza tras SPF.

## Reguły OpenFlow i NDP

Po podłączeniu przełącznika sterownik czyści tablicę 0 i instaluje pięć reguł:

| Priorytet | Dopasowanie | Akcja |
|---|---|---|
| 300 | IPv6, protokół 89, port tranzytowy | Przekazanie do sterownika |
| 250 | ICMPv6 NS, port tranzytowy lub LAN (dwie reguły) | Przekazanie do sterownika |
| 100 | Port LAN, MAC bramy LAN, adres źródłowy skonfigurowanego hosta, cel `2000::/3` | Zmniejszenie Hop Limit, zmiana MAC źródła i celu, wyjście do FRR |
| 100 | Port tranzytowy, MAC bramy tranzytowej, docelowy adres skonfigurowanego hosta | Zmniejszenie Hop Limit, zmiana MAC źródła i celu, wyjście do LAN |

Reguły nie obejmują dowolnego ruchu IPv6. Aplikacja nie instaluje reguły table-miss.

Sterownik odpowiada na wybrane komunikaty Neighbor Solicitation dotyczące `2001:db8:1::1` i `fe80::10` (S1) oraz `2001:db8:2::1` i `fe80::11` (S2), m.in. weryfikując port, oczekiwany MAC źródłowy i Hop Limit równy 255. Nie implementuje odpowiedzi Echo Reply dla logicznych bram.

Ruting w klasycznej części topologii jest obliczany przez FRRouting; przekazywanie przez OVS odbywa się natomiast na podstawie statycznych reguł zdefiniowanych w aplikacji.

## Granice implementacji

To demonstrator dla stałej topologii, a nie pełny ruter OSPFv3. Negocjacja DBD zakłada rolę Master po stronie sterownika. Odbiór zdalnych LSA służy realizacji wymiany, żądań i potwierdzeń, bez kompletnej zdalnej LSDB i bez SPF. Nie ma obsługi dowolnej topologii, wielu sąsiadów na logiczny ruter, wielu obszarów czy wyboru DR/BDR.

Wewnętrzny stan `synchronized` w Peer nie jest równoważny potwierdzonemu stanowi Full FRRouting. Stan sąsiedztwa, LSDB, tablice rutingu i ruch IPv6 weryfikuje się niezależnie. Zobacz [metodykę badań](../research/README.md).
