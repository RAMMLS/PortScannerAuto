#!/bin/bash

# ============================================================
# mass_scan.sh - Массовое параллельное сканирование Nmap
# Поддерживает файлы .pcap/.pcapng и списки IP.
# ============================================================

set -euo pipefail

show_help() {
  cat <<EOF
Использование: $0 [ОПЦИИ] <источник_IP>

Источник_IP: текстовый файл с IP (.txt) или дамп Wireshark (.pcap/.pcapng)

ОПЦИИ:
  -c, --config FILE       Конфиг-файл (по умолчанию scan.conf)
  -o, --output FILE       Файл результатов (по умолчанию scan_results_all.txt)
  -j, --jobs N            Параллельных процессов (по умолчанию 10)
  --nmap-opts "OPTS"      Параметры nmap
  --timeout SEC           Таймаут на хост (сек, по умолчанию 1800)
  --keep-temp             Не удалять временные файлы
  --verbose               Подробный вывод в консоль (по умолчанию)

  --ipv4-only             Только IPv4
  --ipv6-only             Только IPv6
  --include-private       Включать приватные IP (10.x, 172.16-31.x, 192.168.x)
  --exclude-private       Исключать приватные IP (по умолчанию)
  --include-broadcast     Включать широковещательные и multicast

  -h, --help              Справка

ПРИМЕРЫ:
  $0 ips.txt
  $0 --include-private capture.pcapng
  $0 --nmap-opts "-p 80,443" --jobs 20 network.pcap
EOF
}

# ------------------- Извлечение IP из pcap -----------------
extract_ips_from_pcap() {
  local pcap_file="$1"
  local temp_ip_file="$2"
  local ip_version="${IP_VERSION:-4}"
  local include_private="${INCLUDE_PRIVATE:-false}"
  local include_broadcast="${INCLUDE_BROADCAST:-false}"

  echo "  Используем tshark для извлечения IP из $pcap_file" >&2

  if ! command -v tshark &>/dev/null; then
    echo "Ошибка: tshark не установлен. Установите wireshark (tshark)." >&2
    return 1
  fi

  local filter=""
  [[ "$ip_version" == "4" ]] && filter="ip" || filter="ipv6"

  # Проверяем наличие IP-пакетов
  local packet_count=$(tshark -r "$pcap_file" -Y "$filter" 2>/dev/null | wc -l)
  if [[ $packet_count -eq 0 ]]; then
    echo "  В дампе не найдено IP-пакетов (фильтр: $filter)" >&2
    return 1
  fi
  echo "  Найдено $packet_count IP-пакетов" >&2

  # Извлекаем уникальные IP
  local raw_ips=$(tshark -r "$pcap_file" -Y "$filter" -T fields -e ip.src -e ip.dst 2>/dev/null | tr '\t' '\n' | sort -u)
  local total_raw=$(echo "$raw_ips" | grep -c .)
  echo "  Уникальных IP (до фильтрации): $total_raw" >&2

  local filtered_ips=""
  local kept=0
  while IFS= read -r ip; do
    [[ -z "$ip" ]] && continue
    if [[ "$ip_version" == "4" ]]; then
      # Проверка формата
      [[ ! "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] && continue
      # Широковещательные
      if [[ "$include_broadcast" != "true" ]]; then
        [[ "$ip" == "0.0.0.0" || "$ip" == "255.255.255.255" ]] && continue
        [[ "$ip" =~ ^22[4-9]\. || "$ip" =~ ^23[0-9]\. ]] && continue
      fi
      # Приватные
      if [[ "$include_private" != "true" ]]; then
        [[ "$ip" =~ ^10\. ]] && continue
        [[ "$ip" =~ ^172\.(1[6-9]|2[0-9]|3[0-1])\. ]] && continue
        [[ "$ip" =~ ^192\.168\. ]] && continue
        [[ "$ip" =~ ^169\.254\. ]] && continue
      fi
    fi
    filtered_ips+="$ip"$'\n'
    ((kept++))
  done <<<"$raw_ips"

  echo "  Отобрано после фильтрации: $kept" >&2
  if [[ $kept -eq 0 ]]; then
    echo "  Все IP отфильтрованы. Попробуйте --include-private или --include-broadcast." >&2
    return 1
  fi

  echo "$filtered_ips" | sort -u | grep -v '^$' >"$temp_ip_file"
}

# ------------------- Загрузка конфигурации -----------------
load_config() {
  [[ -f "$1" ]] && source "$1"
}

# ------------------- Значения по умолчанию -----------------
DEFAULT_NMAP_OPTS="-sS -Pn -T5 --min-rate 10000 --max-retries 1 --min-parallelism 100 -p- -sC -sV"
DEFAULT_PARALLEL_JOBS=10
DEFAULT_OUTPUT_FILE="scan_results_all.txt"
DEFAULT_TIMEOUT=1800
DEFAULT_KEEP_TEMP=false
DEFAULT_IP_VERSION="4"
DEFAULT_INCLUDE_PRIVATE="false"
DEFAULT_INCLUDE_BROADCAST="false"
DEFAULT_VERBOSE="true"

NMAP_OPTS="${NMAP_OPTS:-$DEFAULT_NMAP_OPTS}"
PARALLEL_JOBS="${PARALLEL_JOBS:-$DEFAULT_PARALLEL_JOBS}"
OUTPUT_FILE="${OUTPUT_FILE:-$DEFAULT_OUTPUT_FILE}"
TIMEOUT_SEC="${TIMEOUT_SEC:-$DEFAULT_TIMEOUT}"
KEEP_TEMP="${KEEP_TEMP:-$DEFAULT_KEEP_TEMP}"
IP_VERSION="${IP_VERSION:-$DEFAULT_IP_VERSION}"
INCLUDE_PRIVATE="${INCLUDE_PRIVATE:-$DEFAULT_INCLUDE_PRIVATE}"
INCLUDE_BROADCAST="${INCLUDE_BROADCAST:-$DEFAULT_INCLUDE_BROADCAST}"
VERBOSE="${VERBOSE:-$DEFAULT_VERBOSE}"
CONFIG_FILE="scan.conf"

# ------------------- Разбор аргументов ---------------------
TEMP=$(getopt -o c:o:j:h --long config:,output:,jobs:,nmap-opts:,timeout:,keep-temp,ipv4-only,ipv6-only,include-private,exclude-private,include-broadcast,verbose,help -n "$0" -- "$@")
if [ $? != 0 ]; then
  echo "Ошибка в аргументах" >&2
  exit 1
fi
eval set -- "$TEMP"

while true; do
  case "$1" in
  -c | --config)
    CONFIG_FILE="$2"
    shift 2
    ;;
  -o | --output)
    OUTPUT_FILE="$2"
    shift 2
    ;;
  -j | --jobs)
    PARALLEL_JOBS="$2"
    shift 2
    ;;
  --nmap-opts)
    NMAP_OPTS="$2"
    shift 2
    ;;
  --timeout)
    TIMEOUT_SEC="$2"
    shift 2
    ;;
  --keep-temp)
    KEEP_TEMP=true
    shift
    ;;
  --ipv4-only)
    IP_VERSION="4"
    shift
    ;;
  --ipv6-only)
    IP_VERSION="6"
    shift
    ;;
  --include-private)
    INCLUDE_PRIVATE="true"
    shift
    ;;
  --exclude-private)
    INCLUDE_PRIVATE="false"
    shift
    ;;
  --include-broadcast)
    INCLUDE_BROADCAST="true"
    shift
    ;;
  --verbose)
    VERBOSE="true"
    shift
    ;;
  -h | --help)
    show_help
    exit 0
    ;;
  --)
    shift
    break
    ;;
  *)
    echo "Ошибка!"
    exit 1
    ;;
  esac
done

[[ $# -lt 1 ]] && {
  echo "Ошибка: не указан источник IP."
  show_help
  exit 1
}
SOURCE="$1"

load_config "$CONFIG_FILE"

export NMAP_OPTS PARALLEL_JOBS OUTPUT_FILE TIMEOUT_SEC KEEP_TEMP VERBOSE

# ------------------- Проверки ------------------------------
command -v nmap &>/dev/null || {
  echo "nmap не установлен."
  exit 1
}

# ------------------- Подготовка списка IP -------------------
TEMP_IP_FILE=""
cleanup() {
  [[ -n "$TEMP_IP_FILE" && -f "$TEMP_IP_FILE" && "$KEEP_TEMP" != "true" ]] && rm -f "$TEMP_IP_FILE"
}
trap cleanup EXIT

if [[ "$SOURCE" =~ \.(pcap|pcapng)$ ]]; then
  echo "Извлечение IP-адресов из $SOURCE ..."
  TEMP_IP_FILE=$(mktemp)
  if ! extract_ips_from_pcap "$SOURCE" "$TEMP_IP_FILE"; then
    echo "Не удалось извлечь IP. Возможно, дамп не содержит нужных пакетов."
    exit 1
  fi
  if [ ! -s "$TEMP_IP_FILE" ]; then
    echo "Не найдено подходящих IP-адресов."
    exit 1
  fi
  IP_FILE="$TEMP_IP_FILE"
  echo "Найдено уникальных IP: $(wc -l <"$IP_FILE")"
  echo "Первые 10 IP:"
  head -10 "$IP_FILE"
else
  IP_FILE="$SOURCE"
  [ -f "$IP_FILE" ] || {
    echo "Файл $IP_FILE не найден."
    exit 1
  }
fi

# Проверка прав для SYN
if [[ "$NMAP_OPTS" =~ -sS ]] && [ "$EUID" -ne 0 ]; then
  echo "Предупреждение: SYN-сканирование требует root. Запустите с sudo." >&2
fi

# ------------------- Основная часть -------------------------
TEMP_DIR=".tmp_scans_$$"
mkdir -p "$TEMP_DIR"
echo "Временная папка: $TEMP_DIR"
echo "Итоговый файл: $OUTPUT_FILE"
echo "Количество параллельных процессов: $PARALLEL_JOBS"
echo "Параметры nmap: $NMAP_OPTS"
echo "Таймаут: $TIMEOUT_SEC сек"
echo "----------------------------------------"

scan_ip() {
  local ip="$1"
  local temp_file="$TEMP_DIR/${ip//./_}.tmp"
  local start_time end_time exit_code

  [[ "$VERBOSE" == "true" ]] && echo "[$(date '+%H:%M:%S')] Запуск $ip" >&2

  start_time=$(date +%s)
  echo ">>> [$(date '+%Y-%m-%d %H:%M:%S')] Начало сканирования $ip" >>"$temp_file"
  echo ">>> Команда: nmap $NMAP_OPTS $ip" >>"$temp_file"

  if [[ "$VERBOSE" == "true" ]]; then
    timeout "$TIMEOUT_SEC" sudo nmap $NMAP_OPTS "$ip" 2>&1 | tee -a "$temp_file"
    exit_code=${PIPESTATUS[0]}
  else
    timeout "$TIMEOUT_SEC" sudo nmap $NMAP_OPTS "$ip" >>"$temp_file" 2>&1
    exit_code=$?
  fi

  end_time=$(date +%s)
  duration=$((end_time - start_time))

  if [ $exit_code -eq 124 ]; then
    echo "!!! [$(date '+%Y-%m-%d %H:%M:%S')] Таймаут $ip ($TIMEOUT_SEC сек)" >>"$temp_file"
    [[ "$VERBOSE" == "true" ]] && echo "!!! Таймаут $ip ($duration сек)" >&2
  elif [ $exit_code -eq 0 ]; then
    echo "<<< [$(date '+%Y-%m-%d %H:%M:%S')] Успех $ip (${duration} сек)" >>"$temp_file"
    [[ "$VERBOSE" == "true" ]] && echo "[$(date '+%H:%M:%S')] Готово $ip за ${duration} сек" >&2
  else
    echo "<<< [$(date '+%Y-%m-%d %H:%M:%S')] Ошибка $ip (код $exit_code)" >>"$temp_file"
    [[ "$VERBOSE" == "true" ]] && echo "!!! Ошибка $ip (код $exit_code)" >&2
  fi
  echo "" >>"$temp_file"
  return $exit_code
}
export -f scan_ip

mapfile -t ips < <(grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$IP_FILE")
if [ ${#ips[@]} -eq 0 ]; then
  echo "Нет IP для сканирования." >&2
  rm -rf "$TEMP_DIR"
  exit 1
fi

echo "Найдено хостов: ${#ips[@]}"
echo "----------------------------------------"

if command -v parallel &>/dev/null; then
  echo "Используем GNU parallel с $PARALLEL_JOBS потоками"
  parallel -j "$PARALLEL_JOBS" --line-buffer scan_ip ::: "${ips[@]}"
else
  echo "GNU parallel не найден, используем xargs"
  export -f scan_ip
  printf "%s\n" "${ips[@]}" | xargs -P "$PARALLEL_JOBS" -I {} bash -c 'scan_ip "$@"' _ {}
fi

# ------------------- Объединение результатов ----------------
echo "----------------------------------------"
echo "Объединяем результаты в $OUTPUT_FILE"

{
  echo "====================================================="
  echo "Результаты массового сканирования Nmap"
  echo "Дата: $(date)"
  echo "Параметры nmap: $NMAP_OPTS"
  echo "Количество хостов: ${#ips[@]}"
  echo "====================================================="
  echo ""
} >"$OUTPUT_FILE"

for tmp in "$TEMP_DIR"/*.tmp; do
  [ -f "$tmp" ] && {
    cat "$tmp"
    echo -e "\n---\n"
  } >>"$OUTPUT_FILE"
done

# ------------------- Очистка ---------------------------------
if [ "$KEEP_TEMP" = false ]; then
  rm -rf "$TEMP_DIR"
else
  echo "Временные файлы в $TEMP_DIR"
fi

echo "Готово! Результаты в $OUTPUT_FILE"
