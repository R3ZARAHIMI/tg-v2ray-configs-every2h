import re
import asyncio
import base64
import json
import yaml
import os
import datetime
import ipaddress
import socket
import geoip2.database
from urllib.parse import urlparse, parse_qs, unquote, urlunparse
from pyrogram import Client, enums
from pyrogram.errors import FloodWait
from typing import Optional, Dict, Any, Set, List

# =================================================================================
# Settings and Constants
# =================================================================================

API_ID = int(os.environ.get("API_ID", 0))
API_HASH = os.environ.get("API_HASH", "")
SESSION_STRING = os.environ.get("SESSION_STRING", "")
CHANNELS_STR = os.environ.get('CHANNELS_LIST', "")
GROUPS_STR = os.environ.get('GROUPS_LIST', "")
CHANNEL_SEARCH_LIMIT = int(os.environ.get('CHANNEL_SEARCH_LIMIT', 5))
GROUP_SEARCH_LIMIT = int(os.environ.get('GROUP_SEARCH_LIMIT', 100))

OUTPUT_YAML_PRO = "Config-jo.yaml"
OUTPUT_TXT = "Config_jo.txt"
OUTPUT_JSON_CONFIG_JO = "Config_jo.json"
OUTPUT_ORIGINAL_CONFIGS = "Original-Configs.txt"
OUTPUT_NO_CF = "Config_no_cf.txt"
OUTPUT_LIGHT = "Config_jo_Light.txt"

LIGHT_MAX_AGE_HOURS = 1

WEEKLY_FILE = "conf-week.txt"
HISTORY_FILE = "conf-week-history.json"
GEOIP_DATABASE_PATH = 'dbip-country-lite.mmdb'
NO_CF_HISTORY_FILE = "no_cf_history.json"
BLOCKED_IPS_FILE = "blocked_ips.txt"

CHANNEL_MAX_INACTIVE_DAYS = 4
MAX_CONFIGS_PER_SOURCE = 20

# حداکثر تعداد سرور از یک «مجموعه اعتبارنامه» (یک provider) که در هر فایل منطقه نگه داشته می‌شود
MAX_ENDPOINTS_PER_CRED_CLUSTER = 3
REGION_RETENTION_DAYS = 2
NO_CF_RETENTION_HOURS = 72
WEEKLY_RETENTION_DAYS = 7

V2RAY_PATTERNS = [
    re.compile(r'(vless:\/\/[^\s\'\"<>`|()\[\]{}]+)'), re.compile(r'(vmess:\/\/[^\s\'\"<>`|()\[\]{}]+)'),
    re.compile(r'(trojan:\/\/[^\s\'\"<>`|()\[\]{}]+)'), re.compile(r'(ss:\/\/[^\s\'\"<>`|()\[\]{}]+)'),
    re.compile(r"(hy2://[^\s'\"<>`|()\[\]{}]+)"), re.compile(r"(hysteria2://[^\s'\"<>`|()\[\]{}]+)"),
    re.compile(r"(tuic://[^\s'\"<>`|()\[\]{}]+)")
]
BASE64_PATTERN = re.compile(r"([A-Za-z0-9+/=]{50,})", re.MULTILINE)

SS_VALID_CIPHERS = {
    'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
    'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
    'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
    'rc4-md5', 'chacha20-ietf', 'xchacha20',
    'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
    '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
    '2022-blake3-chacha20-poly1305', 'none'
}

COUNTRY_FLAGS = {'AD': '🇦🇩', 'AE': '🇦🇪', 'AF': '🇦🇫', 'AG': '🇦🇬', 'AI': '🇦🇮', 'AL': '🇦🇱', 'AM': '🇦🇲', 'AO': '🇦🇴', 'AQ': '🇦🇶', 'AR': '🇦🇷', 'AS': '🇦🇸', 'AT': '🇦🇹', 'AU': '🇦🇺', 'AW': '🇦🇼', 'AX': '🇦🇽', 'AZ': '🇦🇿', 'BA': '🇧🇦', 'BB': '🇧🇧', 'BD': '🇧🇩', 'BE': '🇧🇪', 'BF': '🇧🇫', 'BG': '🇧🇬', 'BH': '🇧🇭', 'BI': '🇧🇮', 'BJ': '🇧🇯', 'BL': '🇧🇱', 'BM': '🇧🇲', 'BN': '🇧🇳', 'BO': '🇧🇴', 'BR': '🇧🇷', 'BS': '🇧🇸', 'BT': '🇧🇹', 'BW': '🇧🇼', 'BY': '🇧🇾', 'BZ': '🇧🇿', 'CA': '🇨🇦', 'CC': '🇨🇨', 'CD': '🇨🇩', 'CF': '🇨🇫', 'CG': '🇨🇬', 'CH': '🇨🇭', 'CI': '🇨🇮', 'CK': '🇨🇰', 'CL': '🇨🇱', 'CM': '🇨🇲', 'CN': '🇨🇳', 'CO': '🇨🇴', 'CR': '🇨🇷', 'CU': '🇨🇺', 'CV': '🇨🇻', 'CW': '🇨🇼', 'CX': '🇨🇽', 'CY': '🇨🇾', 'CZ': '🇨🇿', 'DE': '🇩🇪', 'DJ': '🇩🇯', 'DK': '🇩🇰', 'DM': '🇩🇲', 'DO': '🇩🇴', 'DZ': '🇩🇿', 'EC': '🇪🇨', 'EE': '🇪🇪', 'EG': '🇪🇬', 'EH': '🇪🇭', 'ER': '🇪🇷', 'ES': '🇪🇸', 'ET': '🇪🇹', 'FI': '🇫🇮', 'FJ': '🇫🇯', 'FK': '🇫🇰', 'FM': '🇫🇲', 'FO': '🇫🇴', 'FR': '🇫🇷', 'GA': '🇬🇦', 'GB': '🇬🇧', 'GD': '🇬🇩', 'GE': '🇬🇪', 'GF': '🇬🇫', 'GG': '🇬🇬', 'GH': '🇬🇭', 'GI': '🇬🇮', 'GL': '🇬🇱', 'GM': '🇬🇲', 'GN': '🇬🇳', 'GP': '🇬🇵', 'GQ': '🇬🇶', 'GR': '🇬🇷', 'GT': '🇬🇹', 'GU': '🇬🇺', 'GW': '🇬🇼', 'GY': '🇬🇾', 'HK': '🇭🇰', 'HN': '🇭🇳', 'HR': '🇭🇷', 'HT': '🇭🇹', 'HU': '🇭🇺', 'ID': '🇮🇩', 'IE': '🇮🇪', 'IL': '🇮🇱', 'IM': '🇮🇲', 'IN': '🇮🇳', 'IO': '🇮🇴', 'IQ': '🇮🇶', 'IR': '🇮🇷', 'IS': '🇮🇸', 'IT': '🇮🇹', 'JE': '🇯🇪', 'JM': '🇯🇲', 'JO': '🇯🇴', 'JP': '🇯🇵', 'KE': '🇰🇪', 'KG': '🇰🇬', 'KH': '🇰🇭', 'KI': '🇰🇮', 'KM': '🇰🇲', 'KN': '🇰🇳', 'KP': '🇰🇵', 'KR': '🇰🇷', 'KW': '🇰🇼', 'KY': '🇰🇾', 'KZ': '🇰🇿', 'LA': '🇱🇦', 'LB': '🇱🇧', 'LC': '🇱🇨', 'LI': '🇱🇮', 'LK': '🇱🇰', 'LR': '🇱🇷', 'LS': '🇱🇸', 'LT': '🇱🇹', 'LU': '🇱🇺', 'LV': '🇱🇻', 'LY': '🇱🇾', 'MA': '🇲🇦', 'MC': '🇲🇨', 'MD': '🇲🇩', 'ME': '🇲🇪', 'MF': '🇲🇫', 'MG': '🇲🇬', 'MH': '🇲🇭', 'MK': '🇲🇰', 'ML': '🇲🇱', 'MM': '🇲🇲', 'MN': '🇲🇳', 'MO': '🇲🇴', 'MP': '🇲🇵', 'MQ': '🇲🇶', 'MR': '🇲🇷', 'MS': '🇲🇸', 'MT': '🇲🇹', 'MU': '🇲🇺', 'MV': '🇲🇻', 'MW': '🇲🇼', 'MX': '🇲🇽', 'MY': '🇲🇾', 'MZ': '🇲🇿', 'NA': '🇳🇦', 'NC': '🇳🇨', 'NE': '🇳🇪', 'NF': '🇳🇫', 'NG': '🇳🇬', 'NI': '🇳🇮', 'NL': '🇳🇱', 'NO': '🇳🇴', 'NP': '🇳🇵', 'NR': '🇳🇷', 'NU': '🇳🇺', 'NZ': '🇳🇿', 'OM': '🇴🇲', 'PA': '🇵🇦', 'PE': '🇵🇪', 'PF': '🇵🇫', 'PG': '🇵🇬', 'PH': '🇵🇭', 'PK': '🇵🇰', 'PL': '🇵🇱', 'PM': '🇵🇲', 'PN': '🇵🇳', 'PR': '🇵🇷', 'PS': '🇵🇸', 'PT': '🇵🇹', 'PW': '🇵🇼', 'PY': '🇵🇾', 'QA': '🇶🇦', 'RE': '🇷🇪', 'RO': '🇷🇴', 'RS': '🇷🇸', 'RU': '🇷🇺', 'RW': '🇷🇼', 'SA': '🇸🇦', 'SB': '🇸🇧', 'SC': '🇸🇨', 'SD': '🇸🇩', 'SE': '🇸🇪', 'SG': '🇸🇬', 'SH': '🇸🇭', 'SI': '🇸🇮', 'SK': '🇸🇰', 'SL': '🇸🇱', 'SM': '🇸🇲', 'SN': '🇸🇳', 'SO': '🇸🇴', 'SR': '🇸🇷', 'SS': '🇸🇸', 'ST': '🇸🇹', 'SV': '🇸🇻', 'SX': '🇸🇽', 'SY': '🇸🇾', 'SZ': '🇸🇿', 'TC': '🇹🇨', 'TD': '🇹🇩', 'TG': '🇹🇬', 'TH': '🇹🇭', 'TJ': '🇹🇯', 'TK': '🇹🇰', 'TL': '🇹🇱', 'TM': '🇹🇲', 'TN': '🇹🇳', 'TO': '🇹🇴', 'TR': '🇹🇷', 'TT': '🇹🇹', 'TV': '🇹🇻', 'TW': '🇹🇼', 'TZ': '🇹🇿', 'UA': '🇺🇦', 'UG': '🇺🇬', 'US': '🇺🇸', 'UY': '🇺🇾', 'UZ': '🇺🇿', 'VA': '🇻🇦', 'VC': '🇻🇨', 'VE': '🇻🇪', 'VG': '🇻🇬', 'VI': '🇻🇮', 'VN': '🇻🇳', 'VU': '🇻🇺', 'WF': '🇼🇫', 'WS': '🇼🇸', 'YE': '🇾🇪', 'YT': '🇾🇹', 'ZA': '🇿🇦', 'ZM': '🇿🇲', 'ZW': '🇿🇼'}

GEOIP_READER = None
BLOCKED_NETWORKS = []

def load_ip_data():
    global GEOIP_READER
    try:
        GEOIP_READER = geoip2.database.Reader(GEOIP_DATABASE_PATH)
        print(f"✅ Successfully loaded GeoIP database.")
    except Exception: pass

def load_blocked_ips():
    global BLOCKED_NETWORKS
    if os.path.exists(BLOCKED_IPS_FILE):
        try:
            with open(BLOCKED_IPS_FILE, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        try: BLOCKED_NETWORKS.append(ipaddress.ip_network(line, strict=False))
                        except ValueError: pass
        except Exception: pass

def is_clean_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified: return False
        for network in BLOCKED_NETWORKS:
            if ip in network: return False 
        return True 
    except ValueError: return False 

HOSTNAME_RE = re.compile(r'^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$', re.IGNORECASE)
URL_SPLIT_RE = re.compile(r'(?=(?:vless|vmess|trojan|hysteria2|hy2|tuic)://|(?<!vle)(?<!vme)ss://)')
SCHEME_LINE_RE = re.compile(r'^(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://', re.IGNORECASE)

def is_valid_server_host(host: Optional[str]) -> bool:
    if not host:
        return False
    host = host.strip().strip('[]')
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_private)
    except ValueError:
        return bool(HOSTNAME_RE.match(host))

def split_concatenated_urls(url: str) -> List[str]:
    """جدا کردن چند لینک که بدون فاصله/جدول به هم چسبیده‌اند (مثلاً داخل code block تلگرام)."""
    if not url:
        return []
    return [part.strip() for part in URL_SPLIT_RE.split(url.strip()) if part.strip()]

def decode_base64_any(value: str) -> bytes:
    value = (value or '').strip().replace('-', '+').replace('_', '/')
    value += '=' * (-len(value) % 4)
    return base64.b64decode(value, validate=False)

def process_lists():
    ch_list = [ch.strip() for ch in CHANNELS_STR.split(',')] if CHANNELS_STR else []
    gr_list = []
    if GROUPS_STR:
        try: gr_list = [int(g.strip()) for g in GROUPS_STR.split(',')]
        except ValueError: pass
    return ch_list, gr_list

CHANNELS, GROUPS = process_lists()

class V2RayExtractor:
    def __init__(self):
        self.raw_configs: Set[str] = set()
        self.raw_config_times: Dict[str, datetime.datetime] = {}
        self.client = Client("my_account", api_id=API_ID, api_hash=API_HASH, session_string=SESSION_STRING)
        self._country_cache: Dict[str, str] = {}

    def get_country_iso_code(self, host: str) -> str:
        if not host or not GEOIP_READER: return "N/A"
        if host in self._country_cache: return self._country_cache[host]
        try:
            addr = host
            try: socket.inet_aton(host)
            except:
                try: addr = socket.gethostbyname(host)
                except: return "N/A"
            res = GEOIP_READER.country(addr)
            iso = res.country.iso_code or "N/A"
            self._country_cache[host] = iso
            return iso
        except: return "N/A"

    def _valid_proxy(self, proxy: Optional[Dict[str, Any]]) -> bool:
        if not proxy: return False
        if not is_valid_server_host(proxy.get('server')): return False
        try: port = int(proxy.get('port') or 0)
        except (TypeError, ValueError): return False
        if not (1 <= port <= 65535): return False
        typ = proxy.get('type')
        if typ in ('vless', 'vmess', 'tuic') and not proxy.get('uuid'): return False
        if typ in ('trojan', 'ss') and not proxy.get('password'): return False
        if typ == 'ss' and proxy.get('cipher') not in SS_VALID_CIPHERS: return False
        if proxy.get('reality-opts') and len(proxy['reality-opts'].get('public-key') or '') < 43: return False
        return True

    def _endpoint_key(self, proxy: Dict[str, Any]) -> str:
        typ = proxy.get('type', '')
        network = (proxy.get('network') or 'tcp').lower()
        cred = proxy.get('uuid') or proxy.get('password') or ''
        if typ == 'ss':
            cred = f"{proxy.get('cipher', '')}:{cred}"
        return f"{typ}|{network}|{(proxy.get('server') or '').lower()}|{int(proxy.get('port') or 0)}|{cred}"

    def _cred_cluster_key(self, proxy: Dict[str, Any]) -> str:
        typ = proxy.get('type', '')
        cred = proxy.get('uuid') or proxy.get('password') or ''
        if typ == 'ss':
            cred = f"{proxy.get('cipher', '')}:{cred}"
        return f"{typ}|{int(proxy.get('port') or 0)}|{cred}"

    def parse_config_for_clash(self, url: str) -> Optional[Dict[str, Any]]:
        url = (url or '').strip()
        if not url or len(split_concatenated_urls(url)) != 1:
            return None
        parsers = {'vmess://': self.parse_vmess, 'vless://': self.parse_vless, 'trojan://': self.parse_trojan, 'ss://': self.parse_shadowsocks, 'hysteria2://': self.parse_hysteria2, 'hy2://': self.parse_hysteria2, 'tuic://': self.parse_tuic}
        low = url.lower()
        for prefix, parser in parsers.items():
            if low.startswith(prefix):
                try:
                    proxy = parser(url)
                    return proxy if self._valid_proxy(proxy) else None
                except Exception:
                    return None
        return None

    def parse_vmess(self, url: str) -> Optional[Dict[str, Any]]:
        body = url[8:].split('#', 1)[0].strip()
        c = json.loads(decode_base64_any(body).decode('utf-8'))
        server = (c.get('add') or '').strip()
        port = int(c.get('port') or 0)
        uid = c.get('id')
        if not is_valid_server_host(server) or not (1 <= port <= 65535) or not uid:
            return None
        net = (c.get('net') or 'tcp').lower()
        host = (c.get('host') or server).split(',')[0].strip()
        ws_opts = {'path': c.get('path', '/'), 'headers': {'Host': host}} if net == 'ws' else None
        grpc_opts = {'grpc-service-name': c.get('path') or c.get('serviceName') or ''} if net == 'grpc' else None
        return {'name': c.get('ps', ''), 'type': 'vmess', 'server': server, 'port': port, 'uuid': uid, 'alterId': int(c.get('aid', 0) or 0), 'cipher': c.get('scy') or 'auto', 'tls': str(c.get('tls') or '').lower() == 'tls', 'network': net, 'udp': True, 'ws-opts': ws_opts, 'grpc-opts': grpc_opts, 'servername': c.get('sni') or c.get('host')}

    def parse_vless(self, url: str) -> Optional[Dict[str, Any]]:
        p = urlparse(url); q = {k: v[0] for k, v in parse_qs(p.query).items()}
        server = p.hostname; port = p.port or 443; uid = p.username
        if not is_valid_server_host(server) or not (1 <= port <= 65535) or not uid:
            return None
        def fix_b64(s): return s.replace(' ', '+') if s else s
        pbk = fix_b64(q.get('pbk') or q.get('pk'))
        security = (q.get('security') or '').lower()
        reality = None
        if security == 'reality':
            if not pbk or len(pbk) < 43:
                return None
            reality = {'public-key': pbk}
            if q.get('sid'): reality['short-id'] = q.get('sid')
        raw_h = q.get('host') or q.get('sni') or server
        ws_h = raw_h.split(',')[0].strip() if raw_h else server
        net = (q.get('type') or 'tcp').lower()
        ws_opts = {'path': q.get('path', '/'), 'headers': {'Host': ws_h}} if net == 'ws' else None
        grpc_opts = {'grpc-service-name': q.get('serviceName') or q.get('path') or ''} if net == 'grpc' else None
        alpn = [a.strip() for a in (q.get('alpn') or '').split(',') if a.strip()]
        return {'name': unquote(p.fragment or ''), 'type': 'vless', 'server': server, 'port': port, 'uuid': uid, 'udp': True, 'tls': security in ('tls', 'reality'), 'flow': q.get('flow'), 'client-fingerprint': q.get('fp'), 'network': net, 'servername': q.get('sni'), 'ws-opts': ws_opts, 'grpc-opts': grpc_opts, 'reality-opts': reality, 'encryption': q.get('encryption'), 'alpn': alpn or None}

    def parse_trojan(self, url: str) -> Optional[Dict[str, Any]]:
        p = urlparse(url); q = {k: v[0] for k, v in parse_qs(p.query).items()}
        server = p.hostname; port = p.port or 443; password = p.username
        if not is_valid_server_host(server) or not (1 <= port <= 65535) or not password:
            return None
        raw_h = q.get('host') or q.get('sni') or server
        ws_h = raw_h.split(',')[0].strip() if raw_h else server
        net = (q.get('type') or 'tcp').lower()
        ws_opts = {'path': q.get('path', '/'), 'headers': {'Host': ws_h}} if net == 'ws' else None
        grpc_opts = {'grpc-service-name': q.get('serviceName') or q.get('path') or ''} if net == 'grpc' else None
        alpn = [a.strip() for a in (q.get('alpn') or '').split(',') if a.strip()]
        return {'name': unquote(p.fragment or ''), 'type': 'trojan', 'server': server, 'port': port, 'password': password, 'udp': True, 'sni': q.get('sni') or server, 'network': net, 'ws-opts': ws_opts, 'grpc-opts': grpc_opts, 'client-fingerprint': q.get('fp'), 'alpn': alpn or None}

    def parse_shadowsocks(self, url: str) -> Optional[Dict[str, Any]]:
        try:
            content = url[5:]; name = unquote(content.split('#', 1)[1]) if '#' in content else ''
            content = content.split('#', 1)[0].strip()
            if '@' in content:
                u_b64, s_part = content.rsplit('@', 1)
                info = decode_base64_any(unquote(u_b64)).decode('utf-8')
            else:
                decoded = decode_base64_any(unquote(content)).decode('utf-8')
                if '@' not in decoded:
                    return None
                info, s_part = decoded.rsplit('@', 1)
            host, port_s = s_part.rsplit(':', 1)
            port = int(port_s)
            if not is_valid_server_host(host) or not (1 <= port <= 65535):
                return None
            for _ in range(2):
                if info.startswith('ss://'):
                    inner = info[5:]
                    info = decode_base64_any(inner).decode('utf-8')
                else:
                    break
            cipher, pw = info.split(':', 1)
            if cipher == 'chacha20-poly1305': cipher = 'chacha20-ietf-poly1305'
            if cipher not in SS_VALID_CIPHERS or not pw:
                return None
            return {'name': name, 'type': 'ss', 'server': host, 'port': port, 'cipher': cipher, 'password': pw, 'udp': True}
        except Exception:
            return None

    def parse_hysteria2(self, url: str) -> Optional[Dict[str, Any]]:
        p = urlparse(url); q = {k: v[0] for k, v in parse_qs(p.query).items()}
        server = p.hostname; port = p.port or 443
        if not is_valid_server_host(server) or not (1 <= port <= 65535):
            return None
        password = unquote(p.username or p.password or '')
        insecure_raw = (q.get('insecure') or q.get('allowInsecure') or '').lower()
        proxy = {'name': unquote(p.fragment or ''), 'type': 'hysteria2', 'server': server, 'port': port, 'password': password, 'sni': q.get('sni') or server, 'skip-cert-verify': insecure_raw in ('1', 'true', 'yes')}
        if q.get('obfs'):
            proxy['obfs'] = q.get('obfs')
            proxy['obfs-password'] = q.get('obfs-password')
        alpn = [a.strip() for a in (q.get('alpn') or '').split(',') if a.strip()]
        if alpn: proxy['alpn'] = alpn
        return proxy

    def parse_tuic(self, url: str) -> Optional[Dict[str, Any]]:
        p = urlparse(url); q = {k: v[0] for k, v in parse_qs(p.query).items()}
        server = p.hostname; port = p.port or 443
        if not is_valid_server_host(server) or not (1 <= port <= 65535):
            return None
        uuid = unquote(p.username or '')
        password = unquote(p.password or q.get('password') or '')
        if not uuid or not password:
            return None
        proxy = {'name': unquote(p.fragment or ''), 'type': 'tuic', 'server': server, 'port': port, 'uuid': uuid, 'password': password, 'sni': q.get('sni') or server}
        if q.get('congestion_control'): proxy['congestion_control'] = q.get('congestion_control')
        if q.get('udp_relay_mode'): proxy['udp_relay_mode'] = q.get('udp_relay_mode')
        if q.get('insecure') in ('1', 'true', 'yes'): proxy['skip-cert-verify'] = True
        alpn = [a.strip() for a in (q.get('alpn') or '').split(',') if a.strip()]
        if alpn: proxy['alpn'] = alpn
        return proxy

    def generate_sip002_link(self, proxy: Dict[str, Any]) -> str:
        try:
            uinfo = base64.urlsafe_b64encode(f"{proxy['cipher']}:{proxy['password']}".encode()).decode().rstrip('=')
            return f"ss://{uinfo}@{proxy['server']}:{proxy['port']}#{proxy.get('name', 'Shadowsocks')}"
        except Exception:
            return None

    def _clean_code_text(self, text: str) -> str:
        """حفظ مرز بین چند لینک داخل code block؛ فقط خطوط ادامهٔ یک لینک شکسته را به هم می‌چسباند."""
        out, buf = [], ''
        for raw_line in (text or '').replace('\r', '').split('\n'):
            line = raw_line.replace(' ', '').strip()
            if not line:
                if buf:
                    out.append(buf); buf = ''
                continue
            if SCHEME_LINE_RE.match(line):
                if buf: out.append(buf)
                buf = line
            else:
                buf += line
        if buf: out.append(buf)
        return '\n'.join(out)

    async def find_raw_configs_from_chat(self, chat_id: int, limit: int):
        local_configs = set()
        local_times: Dict[str, datetime.datetime] = {}
        try:
            active = False
            async for m in self.client.get_chat_history(chat_id, limit=1):
                if m.date > (datetime.datetime.now() - datetime.timedelta(days=CHANNEL_MAX_INACTIVE_DAYS)): active = True
                break 
            if not active: return
            async for msg in self.client.get_chat_history(chat_id, limit=limit):
                if len(local_configs) >= MAX_CONFIGS_PER_SOURCE: break
                text = (msg.text or msg.caption or "")
                texts = [text]
                if msg.entities:
                    for e in msg.entities:
                        if e.type in [enums.MessageEntityType.CODE, enums.MessageEntityType.PRE]:
                            texts.append(self._clean_code_text(text[e.offset : e.offset + e.length]))
                for b64 in BASE64_PATTERN.findall(text):
                    try:
                        decoded = decode_base64_any(b64).decode('utf-8', errors='ignore')
                        if decoded: texts.append(decoded)
                    except Exception: pass
                for t in texts:
                    found = []
                    for pattern in V2RAY_PATTERNS:
                        for raw_u in pattern.findall(t):
                            found.extend(split_concatenated_urls(raw_u))
                    for u in found:
                        u = u.strip()
                        if not u: continue
                        if not u.lower().startswith('vmess://') and '#' in u:
                            u = u.split('#', 1)[0]
                        if u in local_configs: continue
                        if self.parse_config_for_clash(u) is None: continue
                        if len(local_configs) >= MAX_CONFIGS_PER_SOURCE: break
                        local_configs.add(u)
                        if msg.date and (u not in local_times or msg.date > local_times[u]):
                            local_times[u] = msg.date
                    if len(local_configs) >= MAX_CONFIGS_PER_SOURCE: break
            res = list(local_configs)[:MAX_CONFIGS_PER_SOURCE]
            print(f"   ✅ Fetched {len(res)} configs from {chat_id}")
            self.raw_configs.update(res)
            for u in res:
                if u not in self.raw_config_times or local_times.get(u, datetime.datetime.min) > self.raw_config_times[u]:
                    self.raw_config_times[u] = local_times[u]
        except FloodWait as e:
            await asyncio.sleep(e.value + 2); await self.find_raw_configs_from_chat(chat_id, limit)

    def handle_weekly_file(self, new_configs: List[str]):
        now = datetime.datetime.now()
        cutoff = now - datetime.timedelta(days=WEEKLY_RETENTION_DAYS)
        hist = {}
        if os.path.exists(HISTORY_FILE):
            try:
                with open(HISTORY_FILE, 'r') as f: hist = json.load(f)
            except Exception: hist = {}
        new_h: Dict[str, Dict[str, str]] = {}

        def put(link: str, date_str: str):
            proxy = self.parse_config_for_clash(link)
            if not proxy: return
            key = self._endpoint_key(proxy)
            prev = new_h.get(key)
            if prev is None or date_str >= prev['date']:
                new_h[key] = {"link": link, "date": date_str}

        for data in (hist.values() if isinstance(hist, dict) else []):
            try:
                if datetime.datetime.fromisoformat(data['date']) <= cutoff: continue
                put(data.get('link', ''), data['date'])
            except Exception: continue
        for c in new_configs:
            put(c, now.isoformat())

        with open(HISTORY_FILE, 'w') as f: json.dump(new_h, f, indent=2)
        lns = [v['link'] for v in new_h.values()]
        with open(WEEKLY_FILE, 'w', encoding='utf-8') as f: f.write("\n".join(sorted(lns)))
        print(f"📅 7-Day Weekly: Total {len(lns)} configs.")

    def handle_no_cf_retention(self, new_configs: List[str]):
        now = datetime.datetime.now()
        cutoff = now - datetime.timedelta(hours=NO_CF_RETENTION_HOURS)
        hist = {}
        if os.path.exists(NO_CF_HISTORY_FILE):
            try:
                with open(NO_CF_HISTORY_FILE, 'r') as f: hist = json.load(f)
            except Exception: hist = {}
        new_h: Dict[str, Dict[str, str]] = {}

        def put(link: str, date_str: str):
            proxy = self.parse_config_for_clash(link)
            if not proxy: return
            key = self._endpoint_key(proxy)
            prev = new_h.get(key)
            if prev is None or date_str >= prev['date']:
                new_h[key] = {"link": link, "date": date_str}

        for data in (hist.values() if isinstance(hist, dict) else []):
            try:
                if datetime.datetime.fromisoformat(data['date']) <= cutoff: continue
                put(data.get('link', ''), data['date'])
            except Exception: continue
        for c in new_configs:
            put(c, now.isoformat())

        with open(NO_CF_HISTORY_FILE, 'w') as f: json.dump(new_h, f, indent=2)
        lns = [v['link'] for v in new_h.values()]
        with open(OUTPUT_NO_CF, 'w', encoding='utf-8') as f: f.write("\n".join(sorted(lns)))
        print(f"⏱️ 72h Retention: Total {len(lns)} configs.")

    def handle_country_retention(self, country_dict: Dict[str, List[str]]):
        os.makedirs('regions', exist_ok=True)
        TARGET_COUNTRIES = ['US', 'UK', 'NL', 'FR', 'DE', 'FI', 'TR']
        HISTORY_FILE_REGION = "regions/country_history.json"
        now = datetime.datetime.now()
        cutoff = now - datetime.timedelta(days=REGION_RETENTION_DAYS)
        hist = {}
        if os.path.exists(HISTORY_FILE_REGION):
            try:
                with open(HISTORY_FILE_REGION, 'r') as f: hist = json.load(f)
            except Exception: hist = {}
        new_hist: Dict[str, Dict[str, Dict[str, str]]] = {}

        def put(iso: str, link: str, date_str: str, verify_country: bool = False):
            if iso not in TARGET_COUNTRIES: return
            try: datetime.datetime.fromisoformat(date_str)
            except Exception: return
            proxy = self.parse_config_for_clash(link)
            if not proxy: return
            srv = proxy.get('server') or ''
            if not is_clean_ip(srv): return
            if verify_country and GEOIP_READER:
                actual = self.get_country_iso_code(srv)
                if actual == 'GB': actual = 'UK'
                if actual != iso: return
            key = self._endpoint_key(proxy)
            new_hist.setdefault(iso, {})
            prev = new_hist[iso].get(key)
            if prev is None or date_str >= prev['date']:
                new_hist[iso][key] = {"link": link, "date": date_str}

        # پاک‌سازی تاریخچه: حذف لینک‌های خراب/چسبیده، منقضی‌شده، غیر IP تمیز و با کشور ناهمخوان
        for iso, configs in (hist.items() if isinstance(hist, dict) else []):
            if iso not in TARGET_COUNTRIES or not isinstance(configs, dict): continue
            for data in configs.values():
                try:
                    if datetime.datetime.fromisoformat(data['date']) <= cutoff: continue
                except Exception: continue
                put(iso, data.get('link', ''), data['date'], verify_country=True)

        for iso, links in country_dict.items():
            for link in links:
                put(iso, link, now.isoformat(), verify_country=False)

        with open(HISTORY_FILE_REGION, 'w') as f:
            json.dump(new_hist, f, indent=2)

        # نوشتن فایل هر کشور با حذف endpointهای تکراری و سقف تعداد سرور از هر provider
        for iso in TARGET_COUNTRIES:
            configs = new_hist.get(iso, {})
            entries = sorted(configs.values(), key=lambda x: (x.get('date', ''), x.get('link', '')), reverse=True)
            cluster_counts: Dict[str, int] = {}
            kept = []
            for data in entries:
                proxy = self.parse_config_for_clash(data['link'])
                if not proxy: continue
                ck = self._cred_cluster_key(proxy)
                if cluster_counts.get(ck, 0) >= MAX_ENDPOINTS_PER_CRED_CLUSTER: continue
                cluster_counts[ck] = cluster_counts.get(ck, 0) + 1
                kept.append(data['link'])
            with open(f"regions/conf-{iso}.txt", 'w', encoding='utf-8') as f:
                f.write("\n".join(sorted(kept)))

        print(f"🌍 Country Subs in 'regions/': Updated {[c for c in TARGET_COUNTRIES if new_hist.get(c)]}")

    def prepare_proxies(self, proxies: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        clean_p, seen, seen_keys = [], set(), set()
        for original in proxies:
            p = dict(original)
            if not self._valid_proxy(p): continue
            p['port'] = int(p['port'])
            net = (p.get('network') or 'tcp').lower()
            # xhttp/httpupgrade/h2 در خروجی Clash/Sing-box این اسکریپت پیاده‌سازی نشده‌اند
            if net in ('xhttp', 'httpupgrade', 'h2', 'http'):
                continue
            p['network'] = net if net in ('tcp', 'ws', 'grpc') else 'tcp'
            srv = (p.get('server') or '').lower()
            if not srv or any(x in srv for x in ['update', 'subscription', 'dayyyy']) or len(srv) > 60: continue

            sni = p.get('servername') or p.get('sni')
            if sni and re.search(r'[^\w\.\-]', sni):
                p['servername'] = p['sni'] = p['server']
            if p.get('ws-opts'):
                headers = p['ws-opts'].setdefault('headers', {})
                if not headers.get('Host'):
                    headers['Host'] = p['server']
            if p.get('reality-opts') and len(p['reality-opts'].get('public-key') or '') < 43: continue
            if str(p.get('encryption') or '').lower() in ('', 'none'):
                p.pop('encryption', None)

            key = self._endpoint_key(p)
            if key in seen_keys: continue
            seen_keys.add(key)

            name = p.get('name') or p['server']; count = 1; orig = name
            while name in seen:
                name = f"{orig}_{count}"; count += 1
            p['name'] = name; seen.add(name)
            clean_p.append({k: v for k, v in p.items() if v is not None and v != ''})
        return clean_p

    def build_pro_config(self, proxies):
        clean_p = self.prepare_proxies(proxies)
        if not clean_p: return {}
        clean_n = [p['name'] for p in clean_p]
        return {
            'mixed-port': 7890, 'ipv6': True, 'allow-lan': False, 'tcp-concurrent': True,
            'log-level': 'warning', 'mode': 'rule', 'external-controller': '127.0.0.1:9090',
            'dns': {
                'enable': True, 'ipv6': True, 'listen': '127.0.0.1:1053', 'enhanced-mode': 'redir-host',
                'nameserver': ['https://8.8.8.8/dns-query#✅ Selector'],
                'proxy-server-nameserver': ['8.8.8.8#DIRECT'], 'direct-nameserver': ['8.8.8.8#DIRECT'],
                'nameserver-policy': {
                    'rule-set:openai': '178.22.122.100#DIRECT',
                    'rule-set:googleai': '178.22.122.100#DIRECT',
                    'rule-set:microsoft': '178.22.122.100#DIRECT',
                    'rule-set:ir': '8.8.8.8#DIRECT'
                }
            },
            'tun': {
                'enable': True, 'stack': 'mixed', 'auto-route': True, 'strict-route': True,
                'auto-detect-interface': True, 'dns-hijack': ['any:53', 'tcp://any:53'], 'mtu': 9000
            },
            'sniffer': {
                'enable': True, 'force-dns-mapping': True, 'parse-pure-ip': True, 'override-destination': True,
                'sniff': {
                    'HTTP': {'ports': [80, 8080, 8880, 2052, 2082, 2086, 2095]},
                    'TLS': {'ports': [443, 8443, 2053, 2083, 2087, 2096]}
                }
            },
            'proxies': clean_p,
            'proxy-groups': [
                {'name': '✅ Selector', 'type': 'select', 'proxies': ['💥 Best Ping 🚀', 'DIRECT', *clean_n]},
                {'name': '💥 Best Ping 🚀', 'type': 'url-test', 'proxies': clean_n, 'url': 'https://www.gstatic.com/generate_204', 'interval': 30, 'tolerance': 50}
            ],
            'rule-providers': {
                'ir': {'type': 'http', 'behavior': 'domain', 'format': 'text', 'url': "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ir.txt", 'path': './ruleset/ir.txt', 'interval': 86400},
                'ir-cidr': {'type': 'http', 'behavior': 'ipcidr', 'format': 'text', 'url': "https://raw.githubusercontent.com/Chocolate4U/Iran-clash-rules/release/ircidr.txt", 'path': './ruleset/ir-cidr.txt', 'interval': 86400},
                'openai': {'type': 'http', 'behavior': 'domain', 'format': 'yaml', 'url': "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/openai.yaml", 'path': './ruleset/openai.yaml', 'interval': 86400},
                'googleai': {'type': 'http', 'behavior': 'domain', 'format': 'yaml', 'url': "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/google-deepmind.yaml", 'path': './ruleset/googleai.yaml', 'interval': 86400},
                'microsoft': {'type': 'http', 'behavior': 'domain', 'format': 'yaml', 'url': "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/microsoft.yaml", 'path': './ruleset/microsoft.yaml', 'interval': 86400}
            },
            'rules': [
                'GEOIP,lan,DIRECT,no-resolve', 'NETWORK,udp,REJECT',
                'RULE-SET,ir,DIRECT', 'RULE-SET,openai,DIRECT', 'RULE-SET,googleai,DIRECT',
                'RULE-SET,microsoft,DIRECT', 'RULE-SET,ir-cidr,DIRECT', 'MATCH,✅ Selector'
            ]
        }

    def build_sing_box_config(self, proxies: List[Dict[str, Any]]) -> Dict[str, Any]:
        outbounds = []
        for p in self.prepare_proxies(proxies):
            typ = p['type']
            sb_out = {'type': 'shadowsocks' if typ == 'ss' else typ, 'tag': p['name'], 'server': p['server'], 'server_port': int(p['port'])}
            tls = None
            if typ == 'vmess':
                sb_out.update({'uuid': p['uuid'], 'alter_id': int(p.get('alterId', 0) or 0), 'security': p.get('cipher') or 'auto'})
                if p.get('tls'):
                    tls = {'enabled': True}
                    sni = p.get('servername') or p.get('sni')
                    if sni: tls['server_name'] = sni
            elif typ == 'vless':
                sb_out['uuid'] = p['uuid']
                if p.get('flow'): sb_out['flow'] = p['flow']
                if p.get('encryption') and str(p['encryption']).lower() != 'none':
                    sb_out['encryption'] = p['encryption']
                if p.get('tls') or p.get('reality-opts'):
                    tls = {'enabled': True}
                    sni = p.get('servername') or p.get('sni')
                    if sni: tls['server_name'] = sni
                    if p.get('client-fingerprint'):
                        tls['utls'] = {'enabled': True, 'fingerprint': p['client-fingerprint']}
                    if p.get('reality-opts'):
                        ro = p['reality-opts']
                        rel = {'enabled': True, 'public_key': ro.get('public-key', '')}
                        if ro.get('short-id'): rel['short_id'] = ro['short-id']
                        tls['reality'] = rel
            elif typ == 'trojan':
                sb_out['password'] = p['password']
                tls = {'enabled': True}
                if p.get('sni'): tls['server_name'] = p['sni']
                if p.get('client-fingerprint'):
                    tls['utls'] = {'enabled': True, 'fingerprint': p['client-fingerprint']}
            elif typ == 'ss':
                sb_out.update({'method': p['cipher'], 'password': p['password']})
            elif typ == 'hysteria2':
                sb_out['password'] = p.get('password') or ''
                if p.get('obfs'):
                    sb_out['obfs'] = {'type': p['obfs'], 'password': p.get('obfs-password') or ''}
                tls = {'enabled': True}
                if p.get('sni'): tls['server_name'] = p['sni']
                if p.get('skip-cert-verify'): tls['insecure'] = True
            elif typ == 'tuic':
                sb_out.update({'uuid': p.get('uuid') or '', 'password': p.get('password') or ''})
                if p.get('congestion_control'): sb_out['congestion_control'] = p['congestion_control']
                if p.get('udp_relay_mode'): sb_out['udp_relay_mode'] = p['udp_relay_mode']
                tls = {'enabled': True}
                if p.get('sni'): tls['server_name'] = p['sni']
                if p.get('skip-cert-verify'): tls['insecure'] = True
            if tls is not None:
                if p.get('alpn'): tls['alpn'] = p['alpn']
                sb_out['tls'] = tls
            if p.get('ws-opts'):
                sb_out['transport'] = {'type': 'ws', 'path': p['ws-opts'].get('path', '/'), 'headers': p['ws-opts'].get('headers') or {}}
            elif p.get('network') == 'grpc' and p.get('grpc-opts'):
                sb_out['transport'] = {'type': 'grpc', 'service_name': p['grpc-opts'].get('grpc-service-name', '')}
            outbounds.append(sb_out)
        tags = [o['tag'] for o in outbounds]
        return {"log": {"level": "warn"}, "dns": {"servers": [{"tag": "dns_proxy", "address": "https://dns.google/dns-query", "detour": "PROXY"}, {"tag": "dns_direct", "address": "1.1.1.1"}], "rules": [{"outbound": "PROXY", "server": "dns_proxy"}, {"rule_set": ["geosite-ir", "geoip-ir"], "server": "dns_direct"}], "final": "dns_direct"}, "inbounds": [{"type": "mixed", "listen": "0.0.0.0", "listen_port": 2080}], "outbounds": [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}, {"type": "dns", "tag": "dns-out"}, *outbounds, {"type": "selector", "tag": "PROXY", "outbounds": ["auto", *tags]}, {"type": "urltest", "tag": "auto", "outbounds": tags, "url": "http://www.gstatic.com/generate_204", "interval": "5m"}], "route": {"rule_set": [{"tag": "geosite-ir", "type": "remote", "format": "binary", "url": "https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-sing-box-rules@rule-set/geosite-ir.srs", "download_detour": "direct"}, {"tag": "geoip-ir", "type": "remote", "format": "binary", "url": "https://cdn.jsdelivr.net/gh/Chocolate4U/Iran-sing-box-rules@rule-set/geoip-ir.srs", "download_detour": "direct"}], "rules": [{"protocol": "dns", "outbound": "dns-out"}, {"rule_set": ["geosite-ir", "geoip-ir"], "outbound": "direct"}], "final": "PROXY"}}

    def save_files(self):
        if not self.raw_configs: return
        valid_raws = set()
        best: Dict[str, tuple] = {}
        for raw in self.raw_configs:
            for u in split_concatenated_urls(raw):
                u = u.strip()
                if not u: continue
                proxy = self.parse_config_for_clash(u)
                if not proxy: continue
                valid_raws.add(u)
                key = self._endpoint_key(proxy)
                msg_date = self.raw_config_times.get(u) or self.raw_config_times.get(raw)
                prev = best.get(key)
                if prev is not None and (prev[0] or datetime.datetime.min) >= (msg_date or datetime.datetime.min):
                    continue
                best[key] = (msg_date, u, proxy)

        p_list, ren_txt, clean_ip, light_txt = [], [], [], []
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        light_cutoff = now_utc - datetime.timedelta(hours=LIGHT_MAX_AGE_HOURS)

        def naive_utc(dt: datetime.datetime) -> Optional[datetime.datetime]:
            return dt.replace(tzinfo=None) if dt and dt.tzinfo is not None else dt
        country_links = {}

        for i, (msg_date, u, proxy) in enumerate(sorted(best.values(), key=lambda x: x[1]), 1):
            srv = proxy.get('server')
            if not srv or srv in ['127.0.0.1', 'localhost', '0.0.0.0']: continue
            try:
                if ipaddress.ip_address(srv).is_loopback: continue
            except: pass

            iso = self.get_country_iso_code(srv); flag = COUNTRY_FLAGS.get(iso, '🏳️')
            proxy['name'] = f"{iso} 💥Config_jo-{i:02d}"
            p_list.append(proxy); name_f = f"{flag} 💥Config_jo-{i:02d}"

            if proxy['type'] == 'ss':
                cp = proxy.copy(); cp['name'] = name_f
                final = self.generate_sip002_link(cp) or f"{u.split('#')[0]}#{name_f}"
            else:
                try:
                    p_u = list(urlparse(u)); p_u[5] = name_f; final = urlunparse(p_u)
                except: final = f"{u.split('#')[0]}#{name_f}"

            ren_txt.append(final)
            msg_date = naive_utc(msg_date)
            if msg_date and msg_date.replace(tzinfo=datetime.timezone.utc) > light_cutoff:
                light_txt.append(final)

            if is_clean_ip(srv):
                clean_ip.append(final)
                if iso and iso != "N/A":
                    if iso == 'GB': iso = 'UK'
                    country_links.setdefault(iso, []).append(final)

        with open(OUTPUT_ORIGINAL_CONFIGS, 'w', encoding='utf-8') as f: f.write("\n".join(sorted(valid_raws)))
        with open(OUTPUT_TXT, 'w', encoding='utf-8') as f: f.write("\n".join(sorted(ren_txt)))
        with open(OUTPUT_LIGHT, 'w', encoding='utf-8') as f: f.write("\n".join(sorted(light_txt)))
        print(f"⚡ Light ({LIGHT_MAX_AGE_HOURS}h): {len(light_txt)} configs.")

        self.handle_no_cf_retention(clean_ip)
        self.handle_weekly_file(ren_txt)
        self.handle_country_retention(country_links)

        os.makedirs('ruleset', exist_ok=True)
        if p_list:
            c_cfg = self.build_pro_config(p_list)
            if c_cfg:
                with open(OUTPUT_YAML_PRO, 'w', encoding='utf-8') as f: yaml.dump(c_cfg, f, allow_unicode=True, sort_keys=False, indent=2)
            with open(OUTPUT_JSON_CONFIG_JO, 'w', encoding='utf-8') as f:
                json.dump(self.build_sing_box_config(p_list), f, ensure_ascii=False, indent=4)
        print(f"⚙️ Total Configs Saved: {len(ren_txt)}")

async def main():
    print("🚀 Starting config extractor..."); load_ip_data(); load_blocked_ips()
    ext = V2RayExtractor()
    async with ext.client:
        async for d in ext.client.get_dialogs(): pass
        tasks = [ext.find_raw_configs_from_chat(ch, CHANNEL_SEARCH_LIMIT) for ch in CHANNELS]
        tasks.extend(ext.find_raw_configs_from_chat(g, GROUP_SEARCH_LIMIT) for g in GROUPS)
        if tasks: await asyncio.gather(*tasks)
    ext.save_files()

if __name__ == "__main__":
    if all([API_ID, API_HASH, SESSION_STRING]): asyncio.run(main())
