# arpspoof

ARP spoofing tool for network security exercises. Poisons the ARP cache of a target and gateway to intercept traffic, then restores the tables on exit.

## Requirements

```
- scapy 
- colorama
```

Root privileges required.

## Usage

```
sudo python arpspoof.py -t <target-ip> -s <gateway-ip> -i <interface>
```

**Example:**

```
sudo python arpspoof.py -t 192.168.1.5 -s 192.168.1.1 -i eth0
```

| Flag | Description |
|------|-------------|
| `-t` | Target IP (victim) |
| `-s` | Spoof IP (gateway) |
| `-i` | Network interface |

Stop with `CTRL+C` — ARP tables are restored automatically.

## Verify

```bash
# On target machine
arp -n

# Capture ARP traffic
sudo tshark -i <interface> -f "arp"
```

```
1  0.000000  52:54:00:xx:xx:33 → Broadcast             ARP  Who has 192.168.122.68? Tell 192.168.122.45
2  0.000594  52:54:00:xx:xx:e4 → 52:54:00:xx:xx:33     ARP  192.168.122.68 is at 52:54:00:xx:xx:e4
3  0.030896  52:54:00:xx:xx:33 → 52:54:00:xx:xx:e4     ARP  192.168.122.1 is at 52:54:00:xx:xx:33
4  0.063839  52:54:00:xx:xx:33 → Broadcast             ARP  Who has 192.168.122.1? Tell 192.168.122.45
5  0.064031  52:54:00:xx:xx:d9 → 52:54:00:xx:xx:33     ARP  192.168.122.1 is at 52:54:00:xx:xx:d9
6  0.095353  52:54:00:xx:xx:33 → 52:54:00:xx:xx:d9     ARP  192.168.122.68 is at 52:54:00:xx:xx:33 (duplicate use of 192.168.122.1 detected!)
...
```
