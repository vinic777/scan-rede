#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scan_rede_simples.py  —  versão 2.0
Descobre na sua rede local:
  1. O endereço do roteador (gateway) e o seu IP
  2. Os dispositivos conectados (IP, MAC, nome) e o que cada um é: fabricante,
     marca, sistema (Android, iOS, Windows...), modelo e serviços (v2.0)
  3. As portas abertas no roteador e nos dispositivos
  4. As portas que o SEU computador está usando (com o programa responsável)
  5. As redes Wi-Fi próximas e como elas interferem na sua (canais, sinal,
     segurança, sugestão de canal e alerta de rede falsa com o mesmo nome)

Só usa a biblioteca padrão do Python (não precisa instalar nada).
Feito para Windows; também funciona no Linux.

Uso:
    python scan_rede_simples.py            -> scan normal
    python scan_rede_simples.py --rapido   -> pula o scan de portas dos dispositivos
    python scan_rede_simples.py --sem-wifi -> pula a análise das redes Wi-Fi
    python scan_rede_simples.py --sem-abrir -> não abre o navegador no fim
    python scan_rede_simples.py --sem-internet -> não baixa a lista de fabricantes

No fim, gera dois arquivos na pasta:
  relatorio_rede_DATA.txt   (texto)
  relatorio_rede_DATA.html  (relatório gráfico; abre no navegador com o botão
                             "Salvar em PDF")

Use apenas na sua própria rede.
"""

import csv
import html
import ipaddress
import os
import random
import platform
import re
import socket
import struct
import subprocess
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import webbrowser

VERSAO = "2.0"
WINDOWS = platform.system() == "Windows"
ENC = "oem" if WINDOWS else "utf-8"

# Portas comuns e o que costuma rodar nelas
PORTAS_COMUNS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP (painel web)", 110: "POP3", 135: "RPC Windows",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB (compartilhamento)",
    515: "Impressora (LPD)", 548: "AFP (Apple)", 554: "RTSP (câmera)",
    631: "Impressora (IPP)", 1900: "UPnP", 3306: "MySQL", 3389: "Área de Trabalho Remota",
    5000: "UPnP/serviços web", 5353: "mDNS", 5555: "ADB (Android)",
    7547: "TR-069 (operadora)", 8000: "HTTP alternativo", 8008: "Chromecast",
    8080: "HTTP alternativo", 8443: "HTTPS alternativo", 8009: "Chromecast",
    9100: "Impressora (RAW)", 37777: "DVR/Câmera", 49152: "UPnP",
    62078: "iPhone (sincronização)", 7000: "AirPlay (Apple)",
}

PORTAS_DE_RISCO = {21, 23, 445, 3389, 5555, 7547}

def rodar(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=30)
        return r.stdout.decode(ENC, errors="ignore")
    except Exception:
        return ""


# ---------------------------------------------------------------- rede local
def meu_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # não envia nada, só descobre a interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def gateway():
    if WINDOWS:
        texto = rodar(["route", "print", "-4", "0.0.0.0"])
        for linha in texto.splitlines():
            partes = linha.split()
            if len(partes) >= 4 and partes[0] == "0.0.0.0" and partes[1] == "0.0.0.0":
                return partes[2]
    else:
        texto = rodar(["ip", "route"])
        m = re.search(r"default via (\S+)", texto)
        if m:
            return m.group(1)
    return None


def pingar(ip):
    if WINDOWS:
        cmd = ["ping", "-n", "1", "-w", "600", ip]
    else:
        cmd = ["ping", "-c", "1", "-W", "1", ip]
    m = re.search(r"ttl[=:](\d+)", rodar(cmd), re.I)
    return int(m.group(1)) if m else None


def tabela_arp():
    """Retorna {ip: mac} a partir do cache ARP do sistema."""
    texto = rodar(["arp", "-a"])
    resultado = {}
    for ip, mac in re.findall(
        r"(\d+\.\d+\.\d+\.\d+)\D+?([0-9a-fA-F]{2}(?:[-:][0-9a-fA-F]{2}){5})", texto
    ):
        mac = mac.replace("-", ":").upper()
        if mac not in ("FF:FF:FF:FF:FF:FF",) and not mac.startswith("01:00:5E"):
            resultado[ip] = mac
    return resultado


def nome_do_host(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""


def mac_aleatorio(mac):
    """Celulares modernos usam MAC 'privado' (aleatório) no Wi-Fi."""
    try:
        return int(mac.split(":")[0], 16) & 0b10 != 0
    except Exception:
        return False


# ---------------------------------------------------------------- portas
def porta_aberta(ip, porta, timeout=0.6):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, porta)) == 0


def escanear_portas(ip):
    with ThreadPoolExecutor(max_workers=50) as ex:
        res = ex.map(lambda p: (p, porta_aberta(ip, p)), PORTAS_COMUNS)
    return sorted(p for p, aberta in res if aberta)


def portas_locais():
    """Portas em escuta no próprio computador, com o programa responsável."""
    itens = []
    if WINDOWS:
        processos = {}
        for linha in rodar(["tasklist", "/FO", "CSV", "/NH"]).splitlines():
            campos = [c.strip('"') for c in linha.split('","')]
            if len(campos) >= 2:
                processos[campos[1]] = campos[0]
        for linha in rodar(["netstat", "-ano"]).splitlines():
            p = linha.split()
            if len(p) >= 5 and p[0] == "TCP" and p[3].upper() in ("LISTENING", "OUVINDO", "ESCUTANDO"):
                endereco, porta = p[1].rsplit(":", 1)
                itens.append(("TCP", endereco, int(porta), processos.get(p[4], "PID " + p[4])))
            elif len(p) >= 4 and p[0] == "UDP":
                endereco, porta = p[1].rsplit(":", 1)
                itens.append(("UDP", endereco, int(porta), processos.get(p[-1], "PID " + p[-1])))
    else:
        for linha in rodar(["ss", "-tulnpH"]).splitlines():
            p = linha.split()
            if len(p) >= 5:
                endereco, porta = p[4].rsplit(":", 1)
                m = re.search(r'"([^"]+)"', linha)
                itens.append((p[0].upper(), endereco, int(porta), m.group(1) if m else "?"))
    # remove duplicatas e ordena
    return sorted(set(itens), key=lambda x: (x[0], x[2]))


# ---------------------------------------------------------------- Wi-Fi
def _chave_valor(linha):
    if ":" not in linha:
        return None, None
    k, v = linha.split(":", 1)
    return k.strip().lower(), v.strip()


def _num(texto):
    m = re.search(r"\d+", texto or "")
    return int(m.group()) if m else None


def _banda(canal, banda_txt=""):
    b = (banda_txt or "").replace(",", ".")
    if "6" in b and "GHz" in b and "2.4" not in b:
        return "6 GHz"
    if "5" in b and "GHz" in b and "2.4" not in b:
        return "5 GHz"
    if "2.4" in b:
        return "2.4 GHz"
    if canal is None:
        return "?"
    return "2.4 GHz" if canal <= 14 else "5 GHz"


def wifi_atual():
    """Dados da rede Wi-Fi à qual este computador está conectado."""
    info = {}
    if WINDOWS:
        for linha in rodar(["netsh", "wlan", "show", "interfaces"]).splitlines():
            k, v = _chave_valor(linha)
            if not k:
                continue
            if k == "ssid":
                info["ssid"] = v
            elif "bssid" in k:
                info["bssid"] = v.upper()
            elif k in ("canal", "channel"):
                info["canal"] = _num(v)
            elif k in ("sinal", "signal"):
                info["sinal"] = _num(v)
            elif k in ("banda", "band"):
                info["banda_txt"] = v
            elif k.startswith("autentica") or k == "authentication":
                info["seguranca"] = v
            elif k.startswith("tipo de r") or k == "radio type":
                info["padrao"] = v
            elif k.startswith(("estado", "state")):
                info["estado"] = v
    else:
        texto = rodar(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
                       "dev", "wifi"])
        for linha in texto.splitlines():
            p = re.split(r"(?<!\\):", linha)
            if p and p[0] == "yes" and len(p) >= 6:
                info = {"ssid": p[1], "bssid": ":".join(p[2:8]).replace("\\", "").upper(),
                        "canal": _num(p[8]), "sinal": _num(p[9]), "seguranca": p[10]}
    if "ssid" in info:
        info["banda"] = _banda(info.get("canal"), info.get("banda_txt", ""))
        return info
    return None


def redes_proximas():
    """Lista de pontos de acesso (cada BSSID) visíveis. Retorna (lista, aviso)."""
    redes = []
    if WINDOWS:
        texto = rodar(["netsh", "wlan", "show", "networks", "mode=bssid"])
        low = texto.lower()
        if "localiza" in low or "location" in low:
            return [], ("O Windows bloqueou a lista de redes por falta de permissão de "
                        "localização. Ative em Configurações > Privacidade e segurança > "
                        "Localização > 'Permitir que aplicativos da área de trabalho "
                        "acessem sua localização' e rode de novo.")
        ssid, seg, cifra, atual = "", "", "", None
        for linha in texto.splitlines():
            k, v = _chave_valor(linha)
            if not k:
                continue
            if re.match(r"^ssid \d+$", k):
                ssid, seg, cifra = v, "", ""
            elif k.startswith("autentica") or k == "authentication":
                seg = v
            elif k.startswith("criptografia") or k == "encryption":
                cifra = v
            elif re.match(r"^bssid \d+$", k):
                atual = {"ssid": ssid, "bssid": v.upper(), "seguranca": seg, "cifra": cifra}
                redes.append(atual)
            elif atual is not None:
                if k in ("sinal", "signal"):
                    atual["sinal"] = _num(v)
                elif k in ("canal", "channel"):
                    atual["canal"] = _num(v)
                elif k in ("banda", "band"):
                    atual["banda_txt"] = v
                elif k.startswith("tipo de r") or k == "radio type":
                    atual["padrao"] = v
    else:
        texto = rodar(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY",
                       "dev", "wifi", "list", "--rescan", "yes"])
        for linha in texto.splitlines():
            p = re.split(r"(?<!\\):", linha)
            if len(p) >= 10:
                redes.append({"ssid": p[0], "bssid": ":".join(p[1:7]).replace("\\", "").upper(),
                              "canal": _num(p[7]), "sinal": _num(p[8]), "seguranca": p[9]})
    for r in redes:
        r["banda"] = _banda(r.get("canal"), r.get("banda_txt", ""))
        r.setdefault("sinal", 0)
    return redes, None


def dbm(pct):
    """Converte o sinal em % (Windows) para dBm aproximado."""
    return round(pct / 2 - 100) if pct is not None else None


def nivel_seguranca(seg, cifra=""):
    s = f"{seg} {cifra}".upper()
    if "ABERT" in s or "OPEN" in s or s.strip() in ("", "--"):
        return "ABERTA (sem senha)", 3
    if "WEP" in s:
        return "WEP (quebrável em minutos)", 3
    if "WPA3" in s:
        return "WPA3 (ótima)", 0
    if "TKIP" in s or ("WPA" in s and "WPA2" not in s):
        return "WPA/TKIP (fraca, antiga)", 2
    if "WPA2" in s:
        return "WPA2 (boa)", 0
    return seg or "?", 1




# ================================================================ análise
SERVICOS_LOCAIS = {
    67: "DHCP", 135: "RPC do Windows", 137: "NetBIOS (nomes)", 138: "NetBIOS (datagramas)",
    139: "NetBIOS (sessão)", 443: "HTTPS", 445: "Compartilhamento de arquivos (SMB)",
    500: "VPN/IPsec", 1900: "UPnP/SSDP (descoberta de aparelhos)",
    2177: "Wi-Fi Direct / projeção de tela", 2869: "UPnP (compartilhamento de mídia)",
    3389: "Área de Trabalho Remota", 4500: "VPN/IPsec", 5040: "Dispositivos conectados do Windows",
    5050: "Dispositivos conectados do Windows", 5353: "mDNS (descoberta de aparelhos)",
    5355: "LLMNR (resolução de nomes local)", 5939: "TeamViewer", 7680: "Otimização de Entrega (Windows Update)",
}

ACESSO_REMOTO = ("teamviewer", "anydesk", "rustdesk", "ultraviewer", "remotepc", "supremo")


SISTEMA = ("svchost.exe", "lsass.exe", "wininit.exe", "services.exe", "spoolsv.exe", "system")


def servico_local(porta, programa=""):
    if porta in SERVICOS_LOCAIS:
        return SERVICOS_LOCAIS[porta]
    if porta in PORTAS_COMUNS:
        return PORTAS_COMUNS[porta]
    if porta >= 49152:
        if programa.lower() in SISTEMA:
            return "Porta dinâmica do Windows (RPC)"
        return "Porta interna do programa"
    return ""


def endereco_local(end):
    return end.startswith(("127.", "[::1]", "::1"))


def endereco_publico(end):
    limpo = end.strip("[]").split("%")[0]
    try:
        ip = ipaddress.ip_address(limpo)
    except ValueError:
        return False
    return ip.is_global and ip.version == 4


URLS_FABRICANTES = [
    "https://www.wireshark.org/download/automated/data/manuf",
    "https://standards-oui.ieee.org/oui/oui.csv",
]
PASTA_DADOS = os.path.join(os.path.expanduser("~"), ".scan_rede")
ARQ_FABRICANTES = os.path.join(PASTA_DADOS, "fabricantes.txt")


def _limpar_fabricante(nome):
    sufixo = (r"[,.]?\s*\b(Co\.?|Ltd\.?|Inc\.?|Corporation|Corp\.?|Corporate|LLC|GmbH|S\.?A\.?|"
              r"Limited|Technologies|Technology|Electronics|Communications?|Trading|Mobile)\.?,?\s*$")
    nome, anterior = nome.strip(), None
    while nome != anterior:
        anterior, nome = nome, re.sub(sufixo, "", nome, flags=re.I).strip(" ,.")
    return (nome or anterior)[:40]


def carregar_fabricantes(usar_internet=True):
    """Tabela {prefixo MAC de 6 dígitos: fabricante}. Baixa a lista uma vez e guarda em
    ~/.scan_rede (atualiza a cada 90 dias). Sem internet, usa a cópia guardada."""
    antiga = (not os.path.exists(ARQ_FABRICANTES) or
              datetime.now().timestamp() - os.path.getmtime(ARQ_FABRICANTES) > 90 * 86400)
    if antiga and usar_internet:
        for url in URLS_FABRICANTES:
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 scan_rede"})
                with urllib.request.urlopen(req, timeout=20) as r:
                    texto = r.read().decode("utf-8", errors="ignore")
                tabela = _ler_fabricantes(texto)
                if len(tabela) > 1000:
                    os.makedirs(PASTA_DADOS, exist_ok=True)
                    with open(ARQ_FABRICANTES, "w", encoding="utf-8") as f:
                        f.writelines(f"{k}\t{v}\n" for k, v in tabela.items())
                    return tabela
            except Exception:
                continue
    if os.path.exists(ARQ_FABRICANTES):
        with open(ARQ_FABRICANTES, encoding="utf-8") as f:
            return dict(l.rstrip("\n").split("\t", 1) for l in f if "\t" in l)
    return {}


def _ler_fabricantes(texto):
    tabela = {}
    if texto.startswith("Registry,"):                      # formato IEEE (CSV)
        for linha in csv.reader(texto.splitlines()[1:]):
            if len(linha) >= 3 and len(linha[1]) == 6:
                tabela[linha[1].upper()] = _limpar_fabricante(linha[2])
        return tabela
    for linha in texto.splitlines():                       # formato Wireshark
        if not linha or linha.startswith("#"):
            continue
        partes = linha.split("\t")
        prefixo = partes[0].strip()
        if "/" in prefixo or len(partes) < 2:
            continue
        chave = prefixo.replace(":", "").replace("-", "").upper()
        if len(chave) != 6:
            continue
        nome = partes[2] if len(partes) > 2 and partes[2].strip() else partes[1]
        tabela[chave] = _limpar_fabricante(nome)
    return tabela


def fabricante_do_mac(mac, tabela):
    if not mac or mac == "—":
        return ""
    if mac_aleatorio(mac):
        return "oculto (MAC privado)"
    return tabela.get(mac.replace(":", "")[:6].upper(), "")


# --- mDNS (o "Bonjour"): muitos aparelhos dizem o próprio nome e os serviços que oferecem
def _dns_nome(nome):
    return b"".join(bytes([len(p)]) + p.encode() for p in nome.split(".") if p) + b"\0"


def _dns_pergunta(nome, tipo):
    return struct.pack(">HHHHHH", random.randint(1, 65535), 0, 1, 0, 0, 0) + \
        _dns_nome(nome) + struct.pack(">HH", tipo, 1)


def _ler_nome(dados, pos, prof=0):
    partes = []
    while pos < len(dados) and prof < 15:
        n = dados[pos]
        if n == 0:
            return ".".join(partes), pos + 1
        if n & 0xC0 == 0xC0:
            ptr = ((n & 0x3F) << 8) | dados[pos + 1]
            resto, _ = _ler_nome(dados, ptr, prof + 1)
            if resto:
                partes.append(resto)
            return ".".join(partes), pos + 2
        partes.append(dados[pos + 1:pos + 1 + n].decode("utf-8", errors="ignore"))
        pos += 1 + n
    return ".".join(partes), pos


def _dns_registros(dados):
    """Lista de (nome, tipo, valor) de uma resposta DNS."""
    regs = []
    try:
        qd, an, ns, ar = struct.unpack(">4H", dados[4:12])
        pos = 12
        for _ in range(qd):
            _, pos = _ler_nome(dados, pos)
            pos += 4
        for _ in range(an + ns + ar):
            nome, pos = _ler_nome(dados, pos)
            tipo, _, _, tam = struct.unpack(">HHIH", dados[pos:pos + 10])
            pos += 10
            ini, pos = pos, pos + tam
            valor = None
            if tipo == 12:                                  # PTR
                valor, _ = _ler_nome(dados, ini)
            elif tipo == 33:                                # SRV
                valor, _ = _ler_nome(dados, ini + 6)
            elif tipo == 16:                                # TXT
                valor, i = [], ini
                while i < pos:
                    n = dados[i]
                    valor.append(dados[i + 1:i + 1 + n].decode("utf-8", errors="ignore"))
                    i += 1 + n
            regs.append((nome, tipo, valor))
    except Exception:
        pass
    return regs


def consultar_mdns(ip, espera=1.2):
    """Pergunta ao aparelho (mDNS unicast) o nome, os serviços e o modelo."""
    info = {"nome": "", "servicos": set(), "modelo": ""}
    reverso = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    perguntas = [(reverso, 12), ("_services._dns-sd._udp.local", 12)]
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.3)
    except OSError:
        return info

    def ouvir(tempo):
        fim = datetime.now().timestamp() + tempo
        while datetime.now().timestamp() < fim:
            try:
                dados, origem = s.recvfrom(9000)
            except (socket.timeout, OSError):
                continue
            if origem[0] != ip:
                continue
            for nome, tipo, valor in _dns_registros(dados):
                if tipo == 12 and nome.endswith("in-addr.arpa") and valor:
                    info["nome"] = valor.replace(".local", "").rstrip(".")
                elif tipo == 12 and nome.startswith("_services._dns-sd") and valor:
                    info["servicos"].add(valor.split(".")[0])
                elif tipo == 12 and valor and nome.startswith("_"):
                    info["servicos"].add(nome.split(".")[0])
                elif tipo == 16 and valor:
                    for item in valor:
                        if item.lower().startswith(("model=", "md=", "am=")):
                            info["modelo"] = info["modelo"] or item.split("=", 1)[1]
                        elif item.lower().startswith("fn=") and not info["nome"]:
                            info["nome"] = item.split("=", 1)[1]
    try:
        for nome, tipo in perguntas:
            s.sendto(_dns_pergunta(nome, tipo), (ip, 5353))
        ouvir(espera)
        if info["nome"] and not info["modelo"]:             # Apple publica o modelo aqui
            s.sendto(_dns_pergunta(f"{info['nome']}._device-info._tcp.local", 16), (ip, 5353))
            ouvir(0.6)
    except OSError:
        pass
    finally:
        s.close()
    return info


SERVICOS_MDNS = {
    "_googlecast": "Chromecast/Google TV", "_androidtvremote2": "Android TV",
    "_airplay": "AirPlay", "_raop": "AirPlay (áudio)", "_companion-link": "Apple Continuidade",
    "_apple-mobdev2": "Sincronização Apple", "_hap": "HomeKit", "_homekit": "HomeKit",
    "_spotify-connect": "Spotify Connect", "_ipp": "Impressão", "_ipps": "Impressão",
    "_printer": "Impressão", "_pdl-datastream": "Impressão", "_scanner": "Scanner",
    "_uscan": "Scanner", "_amzn-wplay": "Amazon (Fire TV/Echo)", "_smb": "Compartilhamento",
    "_workstation": "Computador", "_http": "Página web", "_rtsp": "Vídeo (RTSP)",
    "_sleep-proxy": "Apple (sleep proxy)", "_device-info": "", "_adisk": "Backup Apple",
}

MARCAS_NOME = [
    (r"iphone", "Apple"), (r"ipad", "Apple"), (r"macbook|imac|mac-?mini|\bmac\b", "Apple"),
    (r"galaxy|samsung|\bsm-[a-z]\d", "Samsung"), (r"redmi|xiaomi|poco|\bmi-?\d", "Xiaomi"),
    (r"moto[\s_-]|motorola|\bmoto\b", "Motorola"), (r"oneplus", "OnePlus"),
    (r"realme", "Realme"), (r"pixel", "Google"), (r"huawei|honor", "Huawei"),
    (r"lg-|\blg\b", "LG"), (r"asus", "ASUS"), (r"nokia", "Nokia"), (r"positivo", "Positivo"),
    (r"desktop-|laptop-|notebook", "PC Windows"), (r"android", "Android"),
]


def marca_pelo_nome(texto):
    for padrao, marca in MARCAS_NOME:
        if re.search(padrao, texto, re.I):
            return marca
    return ""


def sistema_pelo_ttl(ttl):
    if not ttl:
        return ""
    if ttl <= 64:
        return "Linux/Android/iOS"
    if ttl <= 128:
        return "Windows"
    return "equipamento de rede"


def identificar(d, gw, meu):
    """Preenche tipo, marca, sistema e detalhes a partir de todas as pistas."""
    p = set(d["portas"] or [])
    serv = d.get("servicos", set())
    texto = f"{d['nome']} {d.get('modelo', '')}".lower()
    fab = d.get("fabricante", "")
    fab_l = fab.lower()
    privado = d["mac"] != "—" and mac_aleatorio(d["mac"])
    marca = marca_pelo_nome(texto) or ("" if fab.startswith("oculto") else fab)
    sistema = sistema_pelo_ttl(d.get("ttl"))

    apple = (62078 in p or "apple" in fab_l or marca == "Apple" or
             serv & {"_companion-link", "_apple-mobdev2", "_raop", "_airplay", "_hap", "_adisk"})
    android = marca in ("Samsung", "Xiaomi", "Motorola", "OnePlus", "Realme", "Google",
                        "Huawei", "Android") or 5555 in p

    if d["ip"] == gw:
        tipo = "Roteador"
    elif d["ip"] == meu:
        tipo, sistema = "Este computador", "Windows" if WINDOWS else "Linux"
    elif p & {554, 37777} or "_rtsp" in serv or re.search(r"hikvision|dahua|intelbras|ezviz|tp-link.*cam|tapo", f"{fab_l} {texto}") and 554 in p:
        tipo = "Câmera / DVR"
    elif p & {9100, 631, 515} or serv & {"_ipp", "_ipps", "_printer", "_pdl-datastream"} or \
            re.search(r"epson|brother|canon|hewlett|\bhp\b|lexmark|kyocera", fab_l):
        tipo = "Impressora"
    elif p & {8008, 8009} or serv & {"_googlecast", "_androidtvremote2", "_amzn-wplay"} or \
            re.search(r"\btv\b|roku|chromecast|fire ?tv|bravia|smart ?tv", texto):
        tipo = "TV / streaming"
    elif apple:
        if "ipad" in texto:
            tipo = "iPad"
        elif re.search(r"macbook|imac|mac-?mini|\bmac\b", texto) or "_adisk" in serv:
            tipo = "Mac"
        elif re.search(r"appletv|apple tv", texto):
            tipo = "TV / streaming"
        else:
            tipo = "iPhone"
        sistema = "iPadOS" if tipo == "iPad" else "macOS" if tipo == "Mac" else \
            "tvOS" if tipo == "TV / streaming" else "iOS"
        marca = "Apple"
    elif android:
        tipo = "Android (ADB ligado)" if 5555 in p else "Celular Android"
        sistema = "Android"
    elif p & {445, 139, 3389} or "_workstation" in serv or (d.get("ttl") or 0) in range(65, 129) \
            or marca == "PC Windows":
        tipo = "Computador"
    elif privado:
        tipo = "Celular / tablet"
    else:
        tipo = "Outro"

    if tipo == "Celular / tablet" and d.get("ttl"):
        sistema = "Android ou iOS"
    elif tipo in ("Câmera / DVR", "Impressora", "Roteador") and (d.get("ttl") or 0) <= 64 and d.get("ttl"):
        sistema = "Linux (embarcado)"
    elif tipo == "TV / streaming" and sistema == "Linux/Android/iOS":
        sistema = "Android TV / Linux"
    if marca == "PC Windows":
        marca = ""
    d["tipo"], d["marca"], d["sistema"] = tipo, marca, sistema
    d["servicos_txt"] = ", ".join(sorted({SERVICOS_MDNS.get(s, s.lstrip("_")) for s in serv
                                          if SERVICOS_MDNS.get(s, s) != ""}))


def agrupar_portas_locais(lista):
    grupos = {}
    for prot, end, porta, prog in lista:
        if prot == "UDP" and porta > 49151:
            continue
        g = grupos.setdefault((prot, porta, prog), {"prot": prot, "porta": porta,
                                                    "programa": prog, "enderecos": set()})
        g["enderecos"].add(end)
    resultado = []
    for g in grupos.values():
        g["exposta"] = any(not endereco_local(e) for e in g["enderecos"])
        g["servico"] = servico_local(g["porta"], g["programa"])
        resultado.append(g)
    return sorted(resultado, key=lambda g: (not g["exposta"], g["prot"], g["porta"]))


def coletar_wifi():
    w = {"minha": wifi_atual(), "redes": [], "aviso": None, "ocupacao": {},
         "mesmo": [], "sobre": [], "sugestao": None, "mensagens": [], "clones": []}
    w["redes"], w["aviso"] = redes_proximas()
    redes, minha = w["redes"], w["minha"]

    for r in redes:
        r["nivel"], r["risco"] = nivel_seguranca(r.get("seguranca", ""), r.get("cifra", ""))
        r["minha"] = bool(minha and r["bssid"] == minha.get("bssid"))
        r["meu_roteador"] = bool(minha and r["bssid"][:14] == minha.get("bssid", "")[:14])
        if r.get("canal"):
            w["ocupacao"].setdefault(r["banda"], {}).setdefault(r["canal"], 0)
            w["ocupacao"][r["banda"]][r["canal"]] += 1
    if minha:
        minha["nivel"], minha["risco"] = nivel_seguranca(minha.get("seguranca", ""))

    if minha and minha.get("canal") and redes:
        meu_canal = minha["canal"]
        prefixo = minha.get("bssid", "")[:14]
        outras = [r for r in redes if not r["bssid"].startswith(prefixo)
                  and r["banda"] == minha["banda"] and r.get("canal")]
        if minha["banda"] == "2.4 GHz":
            interf = [r for r in outras if abs(r["canal"] - meu_canal) < 5]
            w["mesmo"] = [r for r in interf if r["canal"] == meu_canal]
            w["sobre"] = [r for r in interf if r["canal"] != meu_canal]
        else:
            w["mesmo"] = [r for r in outras if r["canal"] == meu_canal]

        def custo(canal):
            total = 0
            for r in outras:
                dist = abs(r["canal"] - canal)
                if minha["banda"] == "2.4 GHz":
                    if dist == 0:
                        total += r["sinal"]
                    elif dist < 5:
                        total += r["sinal"] * 1.5 * (5 - dist) / 5
                elif dist == 0:
                    total += r["sinal"]
            return total

        if minha["banda"] == "2.4 GHz":
            candidatos = [1, 6, 11]
        else:
            candidatos = sorted({36, 40, 44, 48, 149, 153, 157, 161} | {r["canal"] for r in outras})
        melhor = min(candidatos, key=custo)
        if custo(melhor) < custo(meu_canal) * 0.7:
            w["sugestao"] = melhor
            w["mensagens"].append(f"Trocar o canal do roteador de {meu_canal} para {melhor} "
                                  "(menos disputado), no painel do roteador, em Wi-Fi/Wireless.")
        else:
            w["mensagens"].append(f"O canal {meu_canal} já é uma boa escolha para o seu ambiente.")
        if minha["banda"] == "2.4 GHz":
            w["mensagens"].append("Se o roteador tiver 5 GHz, use-o nos aparelhos perto dele: "
                                  "tem muito mais canais livres.")
        w["clones"] = [r for r in redes if r["ssid"] == minha["ssid"]
                       and r["bssid"] != minha.get("bssid")]
    return w


def gerar_alertas(d):
    """Lista de (gravidade, título, detalhe). Gravidade: alta, media, info."""
    a = []
    gw = d["gateway"]
    for disp in d["dispositivos"]:
        p = set(disp["portas"] or [])
        if disp["ip"] == d["meu_ip"]:
            if 445 in p:
                a.append(("info", "Compartilhamento de arquivos ligado neste computador (porta 445)",
                          "Normal em rede de casa. Se você não compartilha pastas, marque a rede "
                          "como Pública em Configurações > Rede e Internet > Wi-Fi."))
            continue
        if p & {554, 37777}:
            a.append(("media", f"Câmera/DVR em {disp['ip']} transmitindo vídeo (porta 554)",
                      "Confira se ela tem senha própria (não a de fábrica) e firmware atualizado. "
                      "Se não reconhece o aparelho, investigue."))
        risco = sorted(p & PORTAS_DE_RISCO)
        if risco:
            nomes = ", ".join(f"{x} ({PORTAS_COMUNS[x]})" for x in risco)
            a.append(("alta" if p & {23, 7547, 5555} else "media",
                      f"Porta(s) sensível(is) aberta(s) em {disp['ip']}: {nomes}",
                      "Desative o serviço se não usar. Telnet, ADB e TR-069 são alvos comuns de ataque."))
        if disp["ip"] == gw and 80 in p:
            a.append(("info", "Painel do roteador acessível pela rede",
                      f"Entre em http://{gw} e garanta que a senha do painel não é a de fábrica."))
    celulares = sum(1 for x in d["dispositivos"] if x["tipo"] == "Celular / tablet"
                    and not x.get("nome"))
    outros = sum(1 for x in d["dispositivos"] if x["tipo"] == "Outro" and not x.get("nome"))
    if celulares + outros:
        a.append(("info", f"{celulares + outros} aparelho(s) sem identificação clara",
                  "Confira se o número bate com os celulares, TVs e aparelhos da casa. "
                  "Se sobrar algum, troque a senha do Wi-Fi."))

    remotos = sorted({g["programa"] for g in d["portas_locais"]
                      if any(r in g["programa"].lower() for r in ACESSO_REMOTO)})
    if remotos:
        a.append(("info", "Programa de acesso remoto instalado: " + ", ".join(remotos),
                  "Se você não usa, desinstale. Golpistas costumam pedir para a vítima abrir esses programas."))
    publicos = sorted({e for g in d["portas_locais"] for e in g["enderecos"] if endereco_publico(e)})
    if publicos:
        a.append(("info", "Endereço público configurado neste computador: " + ", ".join(publicos),
                  "Normalmente indica uma VPN instalada. Rode 'ipconfig' para ver qual adaptador "
                  "usa esse IP. Se você não usa VPN, investigue."))

    w = d.get("wifi")
    if w:
        m = w["minha"]
        if m and m.get("risco", 0) >= 2:
            a.append(("alta", f"Sua rede Wi-Fi usa {m['nivel']}",
                      "Mude para WPA2 ou WPA3 nas configurações de Wi-Fi do roteador."))
        for c in w["clones"]:
            if m and c["nivel"] != m.get("nivel"):
                a.append(("alta", f"Rede com o MESMO nome da sua e segurança diferente ({c['bssid']})",
                          f"Segurança {c['nivel']}. Se não é um repetidor seu, pode ser uma rede falsa "
                          "('evil twin'). Não conecte nela."))
        abertas = sorted({r["ssid"] or "(oculta)" for r in w["redes"] if r["risco"] == 3})
        if abertas:
            a.append(("info", "Redes abertas/WEP por perto: " + ", ".join(abertas),
                      "Evite usar: qualquer pessoa pode ver o que passa por elas."))
        if w["aviso"]:
            a.append(("info", "Lista de redes Wi-Fi bloqueada pelo Windows", w["aviso"]))
        elif m and len(w["redes"]) <= 1:
            a.append(("info", "Só a sua rede Wi-Fi apareceu",
                      "O Windows pode ter usado uma lista antiga. Abra a lista de redes Wi-Fi na barra "
                      "de tarefas, espere carregar e rode o script de novo."))
    ordem = {"alta": 0, "media": 1, "info": 2}
    return sorted(a, key=lambda x: ordem[x[0]])


def coletar(rapido=False, com_wifi=True):
    d = {"inicio": datetime.now(), "meu_ip": meu_ip(), "gateway": gateway(),
         "hostname": socket.gethostname()}
    rede = ipaddress.ip_network(f"{d['meu_ip']}/24", strict=False)
    d["rede"] = str(rede)

    print("[1/5] Procurando dispositivos (pode levar ~30 s)...")
    hosts = [str(h) for h in rede.hosts()]
    with ThreadPoolExecutor(max_workers=100) as ex:
        ttls = {h: t for h, t in zip(hosts, ex.map(pingar, hosts)) if t}
    responderam = set(ttls)
    arp = tabela_arp()
    ips = sorted((responderam | {i for i in arp if ipaddress.ip_address(i) in rede})
                 - {str(rede.broadcast_address), d["meu_ip"]},
                 key=ipaddress.ip_address) + [d["meu_ip"]]
    with ThreadPoolExecutor(max_workers=30) as ex:
        nomes = dict(zip(ips, ex.map(nome_do_host, ips)))

    alvos = ips if not rapido else [d["gateway"]] if d["gateway"] else []
    print(f"[2/5] Verificando portas em {len(alvos)} dispositivo(s)...")
    d["dispositivos"] = []
    for ip in ips:
        nome = nomes.get(ip, "")
        if nome == ip:
            nome = ""
        if ip == d["meu_ip"]:
            nome = nome or d["hostname"]
        disp = {"ip": ip, "mac": arp.get(ip, "—"), "nome": nome, "ttl": ttls.get(ip),
                "portas": escanear_portas(ip) if ip in alvos else None}
        d["dispositivos"].append(disp)

    print("[3/5] Identificando os aparelhos (fabricante, nome, sistema)...")
    tabela = carregar_fabricantes(usar_internet="--sem-internet" not in sys.argv)
    if not tabela:
        print("      (lista de fabricantes indisponível: sem internet na 1ª execução)")
    outros = [x for x in d["dispositivos"] if x["ip"] != d["meu_ip"]]
    with ThreadPoolExecutor(max_workers=30) as ex:
        respostas = dict(zip([x["ip"] for x in outros], ex.map(consultar_mdns, [x["ip"] for x in outros])))
    for disp in d["dispositivos"]:
        m = respostas.get(disp["ip"], {"nome": "", "servicos": set(), "modelo": ""})
        disp["nome"] = disp["nome"] or m["nome"]
        disp["servicos"], disp["modelo"] = m["servicos"], m["modelo"]
        disp["fabricante"] = fabricante_do_mac(disp["mac"], tabela)
        identificar(disp, d["gateway"], d["meu_ip"])

    print("[4/5] Lendo as portas em uso neste computador...")
    d["portas_locais"] = agrupar_portas_locais(portas_locais())

    d["wifi"] = None
    if com_wifi:
        print("[5/5] Analisando as redes Wi-Fi...")
        d["wifi"] = coletar_wifi()

    d["alertas"] = gerar_alertas(d)
    d["duracao"] = (datetime.now() - d["inicio"]).seconds
    return d


# ================================================================ relatório em texto
def descrever(portas):
    if portas is None:
        return "não verificado (--rapido)"
    if not portas:
        return "nenhuma porta comum aberta"
    return ", ".join(f"{p} ({PORTAS_COMUNS.get(p, '?')})" for p in portas)


def relatorio_texto(d):
    L = []
    L += ["=" * 70, f" SCAN DA REDE LOCAL  —  {d['inicio']:%d/%m/%Y %H:%M}", "=" * 70, ""]
    L.append(f"Seu IP ............: {d['meu_ip']}  ({d['hostname']})")
    L.append(f"Roteador (gateway) : {d['gateway'] or 'não encontrado'}")
    L.append(f"Faixa escaneada ...: {d['rede']}")
    L += ["", "-" * 70, f" DISPOSITIVOS ENCONTRADOS: {len(d['dispositivos'])}", "-" * 70]
    for x in d["dispositivos"]:
        L.append(f"  {x['ip']:<16} {x['mac']:<18} {x['tipo']:<20} {x['nome']}")
        extra = " | ".join(v for v in (
            x.get("marca") and f"Marca: {x['marca']}",
            not x.get("marca") and x.get("fabricante") and f"Fabricante: {x['fabricante']}",
            x.get("sistema") and f"Sistema: {x['sistema']}",
            x.get("modelo") and f"Modelo: {x['modelo']}",
            x.get("servicos_txt") and f"Serviços: {x['servicos_txt']}") if v)
        if extra:
            L.append(f"  {'':<16} {extra}")
        L.append(f"  {'':<16} Portas: {descrever(x['portas'])}")
    L += ["", "-" * 70, " PORTAS EM USO NESTE COMPUTADOR", "-" * 70]
    for g in d["portas_locais"]:
        exp = "rede " if g["exposta"] else "local"
        L.append(f"  {g['prot']:<4} {g['porta']:<6} {exp}  {g['programa']:<28} {g['servico']}")
    w = d["wifi"]
    if w:
        L += ["", "-" * 70, " WI-FI", "-" * 70]
        m = w["minha"]
        if m:
            L.append(f"  Sua rede: {m['ssid']} | canal {m.get('canal')} | {m['banda']} | "
                     f"sinal {m.get('sinal')}% | {m['nivel']}")
        for r in sorted(w["redes"], key=lambda x: -x["sinal"]):
            nome = ("★ " if r["minha"] else "") + (r["ssid"] or "(rede oculta)")
            L.append(f"  {nome[:26]:<26} canal {str(r.get('canal')):>3}  {r['banda']:<8} "
                     f"{r['sinal']:>3}%  {r['nivel']}")
        L += [f"  → {msg}" for msg in w["mensagens"]]
    L += ["", "-" * 70, " PONTOS DE ATENÇÃO", "-" * 70]
    rot = {"alta": "[ALTA] ", "media": "[MÉDIA]", "info": "[INFO] "}
    for g, t, det in d["alertas"]:
        L.append(f"  {rot[g]} {t}")
        L.append(f"          {det}")
    L.append(f"\nConcluído em {d['duracao']} s.")
    return "\n".join(L)


# ================================================================ relatório gráfico (HTML)
CORES_TIPO = {
    "Roteador": "#2563eb", "Este computador": "#0d9488", "Computador": "#14b8a6",
    "Celular / tablet": "#8b5cf6", "Câmera / DVR": "#f59e0b", "Impressora": "#64748b",
    "TV / streaming": "#ec4899", "iPhone": "#6b7280", "iPad": "#9ca3af", "Mac": "#475569",
    "Celular Android": "#22c55e", "Android (ADB ligado)": "#ef4444", "Outro": "#94a3b8",
}

CSS = """
*{box-sizing:border-box}
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f1f5f9;color:#0f172a;font-size:14px}
.pagina{max-width:1000px;margin:0 auto;padding:28px}
header{background:linear-gradient(120deg,#1e3a8a,#2563eb);color:#fff;border-radius:14px;padding:24px 28px;
 display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
header h1{margin:0;font-size:24px} header p{margin:4px 0 0;opacity:.85}
button{background:#fff;color:#1e3a8a;border:0;border-radius:8px;padding:10px 18px;font-weight:600;
 font-size:14px;cursor:pointer} button:hover{background:#dbeafe}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:18px 0}
.card{background:#fff;border-radius:12px;padding:16px 18px;box-shadow:0 1px 3px #0001}
.card .n{font-size:30px;font-weight:700} .card .l{color:#64748b;font-size:13px}
section{background:#fff;border-radius:12px;padding:20px 22px;margin:16px 0;box-shadow:0 1px 3px #0001;
 break-inside:avoid-page}
h2{margin:0 0 14px;font-size:18px;color:#1e3a8a}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;background:#f1f5f9;color:#334155;padding:8px;font-weight:600}
td{padding:7px 8px;border-bottom:1px solid #e2e8f0;vertical-align:top}
tr{break-inside:avoid}
.mono{font-family:Consolas,monospace;font-size:12.5px}
.tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:600;color:#fff;
 white-space:nowrap}
.info-grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}
.info-grid div{background:#f8fafc;border-radius:8px;padding:10px 12px}
.info-grid b{display:block;font-size:12px;color:#64748b;font-weight:600}
.dois{display:grid;grid-template-columns:240px 1fr;gap:24px;align-items:center}
.donut{width:200px;height:200px;border-radius:50%;position:relative;margin:auto}
.donut::after{content:"";position:absolute;inset:45px;background:#fff;border-radius:50%}
.donut span{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;
 flex-direction:column;z-index:1;font-size:28px;font-weight:700}
.donut small{font-size:12px;color:#64748b;font-weight:400}
.leg{list-style:none;padding:0;margin:0;columns:2}
.leg li{margin:5px 0} .leg i{display:inline-block;width:12px;height:12px;border-radius:3px;
 margin-right:6px;vertical-align:-1px}
.alerta{border-left:5px solid;border-radius:8px;padding:10px 14px;margin:8px 0;background:#f8fafc}
.alerta b{display:block;margin-bottom:3px}
.alta{border-color:#dc2626;background:#fef2f2} .media{border-color:#f59e0b;background:#fffbeb}
.info{border-color:#3b82f6;background:#eff6ff}
.canais{display:flex;align-items:flex-end;gap:6px;height:150px;border-bottom:2px solid #cbd5e1;
 padding:0 4px;margin-top:8px}
.canais div{flex:1;max-width:48px;background:#93c5fd;border-radius:5px 5px 0 0;position:relative;
 min-height:4px} .canais div.meu{background:#2563eb}
.canais div em{position:absolute;top:-18px;width:100%;text-align:center;font-style:normal;font-size:12px}
.eixo{display:flex;gap:6px;padding:0 4px;font-size:11px;color:#64748b}
.eixo span{flex:1;max-width:48px;text-align:center}
.barra{background:#e2e8f0;border-radius:4px;height:10px;width:120px;display:inline-block;
 vertical-align:middle;margin-right:6px} .barra i{display:block;height:100%;border-radius:4px}
.ok{color:#15803d;font-weight:600} .aviso{color:#d97706;font-weight:600} .ruim{color:#dc2626;font-weight:600}
.dica{color:#475569;font-size:13px}
footer{text-align:center;color:#94a3b8;font-size:12px;margin:20px 0}
@media (max-width:760px){.cards,.info-grid{grid-template-columns:1fr 1fr}.dois{grid-template-columns:1fr}}
@media print{body{background:#fff;font-size:12px}.pagina{padding:0;max-width:none}
 button{display:none} section,.card{box-shadow:none;border:1px solid #e2e8f0}
 header{-webkit-print-color-adjust:exact;print-color-adjust:exact}
 *{-webkit-print-color-adjust:exact;print-color-adjust:exact} @page{size:A4;margin:12mm}}
"""


def _e(x):
    return html.escape(str(x if x is not None else ""))


def _cor_sinal(p):
    return "#16a34a" if p >= 70 else "#f59e0b" if p >= 40 else "#dc2626"


def relatorio_html(d):
    disp = d["dispositivos"]
    alertas = d["alertas"]
    abertas = sum(len(x["portas"] or []) for x in disp)
    w = d["wifi"]
    n_redes = len({r["ssid"] for r in w["redes"]}) if w else 0
    graves = sum(1 for a in alertas if a[0] in ("alta", "media"))

    # --- donut de tipos de aparelho
    contagem = {}
    for x in disp:
        contagem[x["tipo"]] = contagem.get(x["tipo"], 0) + 1
    fatias, ang = [], 0
    for tipo, n in sorted(contagem.items(), key=lambda t: -t[1]):
        fim = ang + 360 * n / len(disp)
        fatias.append(f"{CORES_TIPO.get(tipo, '#94a3b8')} {ang:.1f}deg {fim:.1f}deg")
        ang = fim
    legenda = "".join(f'<li><i style="background:{CORES_TIPO.get(t, "#94a3b8")}"></i>{_e(t)}: '
                      f'<b>{n}</b></li>' for t, n in sorted(contagem.items(), key=lambda t: -t[1]))

    # --- tabela de dispositivos
    linhas = []
    for x in disp:
        cor = CORES_TIPO.get(x["tipo"], "#94a3b8")
        if x["portas"] is None:
            portas = '<span class="dica">não verificado</span>'
        elif not x["portas"]:
            portas = '<span class="dica">nenhuma porta comum aberta</span>'
        else:
            portas = "<br>".join(
                (f'<span class="ruim">{p}</span>' if p in PORTAS_DE_RISCO | {554, 37777}
                 else f"<b>{p}</b>") + f" {_e(PORTAS_COMUNS.get(p, ''))}" for p in x["portas"])
        fab = x.get("marca") or x.get("fabricante") or "—"
        ident = "".join(f"<div>{v}</div>" for v in (
            x["nome"] and f"<b>{_e(x['nome'])}</b>",
            x.get("modelo") and f"Modelo: {_e(x['modelo'])}",
            x.get("servicos_txt") and f'<span class="dica">{_e(x["servicos_txt"])}</span>') if v) or "—"
        linhas.append(f'<tr><td class="mono">{_e(x["ip"])}<br><span class="dica">{_e(x["mac"])}</span></td>'
                      f'<td><span class="tag" style="background:{cor}">{_e(x["tipo"])}</span>'
                      f'<div class="dica" style="margin-top:3px">{_e(x.get("sistema", ""))}</div></td>'
                      f'<td>{_e(fab)}</td><td>{ident}</td><td>{portas}</td></tr>')

    # --- alertas
    rot = {"alta": "Alta", "media": "Média", "info": "Informação"}
    html_alertas = "".join(f'<div class="alerta {g}"><b>[{rot[g]}] {_e(t)}</b>{_e(det)}</div>'
                           for g, t, det in alertas) or "<p class='ok'>Nada a destacar.</p>"

    # --- portas locais
    linhas_locais = "".join(
        f'<tr><td>{g["prot"]}</td><td class="mono"><b>{g["porta"]}</b></td><td>{_e(g["programa"])}</td>'
        f'<td>{_e(g["servico"]) or "—"}</td>'
        f'<td>{"<span class=aviso>rede</span>" if g["exposta"] else "<span class=ok>só local</span>"}</td>'
        f'<td class="mono" style="font-size:11px">{_e(", ".join(sorted(g["enderecos"])))}</td></tr>'
        for g in d["portas_locais"])
    n_expostas = sum(1 for g in d["portas_locais"] if g["exposta"])

    # --- Wi-Fi
    html_wifi = ""
    if w:
        m = w["minha"]
        topo = ""
        if m:
            topo = (f'<div class="info-grid"><div><b>Sua rede</b>{_e(m["ssid"])}</div>'
                    f'<div><b>Canal / banda</b>{_e(m.get("canal"))} · {_e(m["banda"])}</div>'
                    f'<div><b>Sinal</b>{_e(m.get("sinal"))}% (≈ {dbm(m.get("sinal"))} dBm)</div>'
                    f'<div><b>Segurança</b><span class="{"ok" if m["risco"] < 2 else "ruim"}">'
                    f'{_e(m["nivel"])}</span></div></div>')
        graf = ""
        for banda, canais in sorted(w["ocupacao"].items()):
            mx = max(canais.values())
            meus = {r["canal"] for r in w["redes"] if r["meu_roteador"] and r["banda"] == banda}
            colunas = "".join(
                f'<div class="{"meu" if c in meus else ""}" '
                f'style="height:{max(8, 100 * n / mx):.0f}%"><em>{n}</em></div>'
                for c, n in sorted(canais.items()))
            eixo = "".join(f"<span>{c}</span>" for c in sorted(canais))
            graf += (f'<h3 style="font-size:14px;margin:18px 0 22px">Ocupação dos canais — {banda} '
                     f'<span class="dica">(pontos de acesso por canal; azul-escuro = canal usado pelo seu roteador)</span></h3>'
                     f'<div class="canais">{colunas}</div><div class="eixo">{eixo}</div>')
        linhas_redes = "".join(
            f'<tr><td>{"★ " if r["minha"] else ""}{_e(r["ssid"] or "(rede oculta)")}</td>'
            f'<td class="mono">{_e(r["bssid"])}</td><td>{_e(r.get("canal"))}</td><td>{_e(r["banda"])}</td>'
            f'<td><span class="barra"><i style="width:{r["sinal"]}%;background:{_cor_sinal(r["sinal"])}">'
            f'</i></span>{r["sinal"]}%</td>'
            f'<td class="{"ruim" if r["risco"] >= 2 else ""}">{_e(r["nivel"])}</td></tr>'
            for r in sorted(w["redes"], key=lambda x: -x["sinal"]))
        interf = ""
        if m and w["redes"]:
            interf = (f'<p><b>{len(w["mesmo"])}</b> rede(s) no mesmo canal da sua '
                      '<span class="dica">(dividem o tempo de transmissão)</span>')
            if m["banda"] == "2.4 GHz":
                interf += (f' · <b>{len(w["sobre"])}</b> em canais vizinhos que se sobrepõem '
                           '<span class="dica">(geram ruído)</span>')
            interf += "</p>" + "".join(f"<p>→ {_e(msg)}</p>" for msg in w["mensagens"])
        aviso = f'<div class="alerta info">{_e(w["aviso"])}</div>' if w["aviso"] else ""
        html_wifi = (f'<section><h2>Redes Wi-Fi</h2>{topo}{aviso}{interf}{graf}'
                     + (f'<h3 style="font-size:14px;margin:22px 0 8px">Redes visíveis</h3>'
                        f'<table><tr><th>Nome</th><th>BSSID</th><th>Canal</th><th>Banda</th>'
                        f'<th>Sinal</th><th>Segurança</th></tr>{linhas_redes}</table>'
                        if w["redes"] else "")
                     + "</section>")

    return f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Relatório da rede — {d['inicio']:%d/%m/%Y %H:%M}</title><style>{CSS}</style></head><body>
<div class="pagina">
<header><div><h1>Relatório da rede local</h1>
<p>{d['inicio']:%d/%m/%Y às %H:%M} · computador {_e(d['hostname'])} · scan em {d['duracao']} s</p></div>
<button onclick="window.print()">Salvar em PDF</button></header>

<div class="cards">
<div class="card"><div class="n">{len(disp)}</div><div class="l">aparelhos na rede</div></div>
<div class="card"><div class="n">{abertas}</div><div class="l">portas abertas nos aparelhos</div></div>
<div class="card"><div class="n">{n_redes}</div><div class="l">redes Wi-Fi visíveis</div></div>
<div class="card"><div class="n" style="color:{'#dc2626' if graves else '#16a34a'}">{graves}</div>
<div class="l">alertas importantes</div></div></div>

<section><h2>Resumo da conexão</h2><div class="info-grid">
<div><b>Seu IP</b><span class="mono">{_e(d['meu_ip'])}</span></div>
<div><b>Roteador</b><span class="mono">{_e(d['gateway'] or 'não encontrado')}</span></div>
<div><b>Faixa escaneada</b><span class="mono">{_e(d['rede'])}</span></div>
<div><b>Painel do roteador</b>{f'<a href="http://{_e(d["gateway"])}">http://{_e(d["gateway"])}</a>' if d['gateway'] else '—'}</div>
</div></section>

<section><h2>Pontos de atenção</h2>{html_alertas}</section>

<section><h2>Aparelhos conectados</h2>
<div class="dois"><div class="donut" style="background:conic-gradient({', '.join(fatias)})">
<span>{len(disp)}<small>aparelhos</small></span></div><ul class="leg">{legenda}</ul></div>
<table style="margin-top:18px"><tr><th>IP / MAC</th><th>Tipo e sistema</th><th>Marca</th><th>Identificação</th>
<th>Portas abertas</th></tr>{''.join(linhas)}</table>
<p class="dica">O tipo é uma estimativa feita com várias pistas: fabricante do MAC, nome anunciado
pelo aparelho (mDNS), serviços oferecidos, portas abertas e TTL. Celulares com "MAC privado" escondem o
fabricante; nesses casos o nome e os serviços ajudam a identificar.</p></section>

{html_wifi}

<section><h2>Portas em uso neste computador</h2>
<p class="dica">{len(d['portas_locais'])} portas em escuta · <b>{n_expostas}</b> acessíveis pela rede ·
"só local" = só programas deste PC conseguem usar. Portas UDP temporárias foram omitidas.</p>
<table><tr><th>Prot.</th><th>Porta</th><th>Programa</th><th>Para que serve</th><th>Alcance</th>
<th>Endereços</th></tr>{linhas_locais}</table></section>

<footer>Gerado por scan_rede_simples.py v{VERSAO} · use apenas na sua própria rede</footer>
</div></body></html>"""


# ================================================================ principal
def main():
    rapido = "--rapido" in sys.argv
    d = coletar(rapido=rapido, com_wifi="--sem-wifi" not in sys.argv)

    texto = relatorio_texto(d)
    print("\n" + texto)

    base = f"relatorio_rede_{d['inicio']:%Y%m%d_%H%M}"
    with open(base + ".txt", "w", encoding="utf-8") as f:
        f.write(texto)
    caminho_html = os.path.abspath(base + ".html")
    with open(caminho_html, "w", encoding="utf-8") as f:
        f.write(relatorio_html(d))

    print(f"\nRelatório em texto : {base}.txt")
    print(f"Relatório gráfico  : {caminho_html}")
    if "--sem-abrir" not in sys.argv:
        webbrowser.open("file:///" + caminho_html.replace("\\", "/").lstrip("/"))
        print("Abrindo no navegador... clique em 'Salvar em PDF' para gerar o PDF.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nCancelado.")
