# Массовый сканер nmap 

## Дополнительно необходимые бибилиотеки 


```bash 
sudo apt install nmap parallel tshark
```

## Запуск

```bash
# Базовый запуск (извлекает все IPv4, исключая приватные и широковещательные)
sudo ./mass_scan.sh capture.pcapng

# Сканирование всех портов с максимальной скоростью, включая приватные IP
sudo ./mass_scan.sh --include-private --nmap-opts "-sS -Pn -T5 --min-rate 10000 -p-" capture.pcap

# Только публичные IPv4, топ-1000 портов
sudo ./mass_scan.sh --ipv4-only --exclude-private --nmap-opts "--top-ports 1000" network.pcapng
```
