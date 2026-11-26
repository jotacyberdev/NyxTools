# ◈ NyxTools — OSINT & Recon TUI Framework

![Python](https://img.shields.io/badge/Python-3.10%2B-red?style=for-the-badge&logo=python&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-white?style=for-the-badge)
![Dependencies](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-crimson?style=for-the-badge)
![Interface](https://img.shields.io/badge/TUI-TrueColor%2024--bit%20%40%2060%20FPS-black?style=for-the-badge)

**NyxTools** é uma suíte modular de reconhecimento, diagnóstico de rede, auditoria web e inteligência de fontes abertas (OSINT) construída **100% com bibliotecas nativas do Python** — sem dependências externas.

Conta com sequência de abertura cinematográfica em 3 atos a 60 FPS (chuva digital TrueColor, olho de vigilância sub-pixel e boot com efeito *remix*), feedback sonoro nativo no Windows, dashboard interativo *Master-Detail* e navegação otimizada para **teclados 60% (`WASD` + atalhos numéricos)**, além de mouse e setas direcionais.

---

## ⚡ Destaques

- **Zero Dependências Externas:** Executa diretamente com a biblioteca padrão do Python (`socket`, `ssl`, `urllib`, `hashlib`, `ipaddress`, `concurrent.futures`, `winsound`).
- **Interface TUI 60 FPS (TrueColor 24-bit):** Renderização fluida no terminal com cores RGB, sem bibliotecas de terceiros como `curses` ou `rich`.
- **Otimizado para Teclados 60%:** Navegação completa via `W A S D`, troca rápida de categorias com teclas `1` a `6`, busca em tempo real com `/` e suporte a cliques do mouse.
- **Feedback Sonoro Nativo (Windows):** Efeitos sonoros sintéticos assíncronos via `winsound` em *threads* separadas, sem impacto na taxa de quadros.
- **Exportação de Relatórios:** Salve os resultados de qualquer módulo em `.txt` formatado ou `.json` estruturado na pasta `reports/`.
- **Compilação Portátil (`.exe`):** Pronto para empacotamento em executável único via PyInstaller.

---

## 🛠️ Módulos Disponíveis (15 Ferramentas)

| Categoria | Módulo | Descrição |
| :--- | :--- | :--- |
| **Rede & Scan** | `PORT SCANNER` | Varredura TCP multi-thread nas principais portas com identificação de serviços |
| **Rede & Scan** | `MONITOR PING` | Teste de latência ICMP e perda de pacotes |
| **Rede & Scan** | `CALC SUB-REDE` | Cálculo de máscara, wildcard, broadcast, faixa útil e total de hosts CIDR |
| **Rede & Scan** | `MEU IP & REDE` | Identificação de hostname, IP local e IP público WAN |
| **Web & SSL** | `AUDITOR HTTP` | Inspeção de cabeçalhos de segurança (`HSTS`, `CSP`, `X-Frame-Options`, etc.) |
| **Web & SSL** | `INSPETOR SSL/TLS` | Validade, emissor, cipher e versão do protocolo TLS |
| **Web & SSL** | `BANNER GRABBER` | Captura de banner bruto em serviços TCP |
| **Web & SSL** | `RESOLVER DNS` | Resolução de registros IPv4/IPv6 e consulta reversa PTR |
| **OSINT & Intel** | `GEO IP & ASN` | Geolocalização, provedor ISP, organização e ASN |
| **OSINT & Intel** | `RDAP / WHOIS` | Consulta oficial de registro, status e expiração de domínios (`.br` e globais) |
| **OSINT & Intel** | `SUBDOMÍNIOS` | Enumeração passiva de subdomínios via logs de Certificate Transparency (`crt.sh`) |
| **OSINT & Intel** | `CNPJ & CEP BR` | Consulta pública de dados cadastrais e endereços via BrasilAPI |
| **Cripto & Encode** | `MULTI-HASH` | Geração simultânea de digests `MD5`, `SHA-1`, `SHA-256` e `SHA-512` |
| **Cripto & Encode** | `CODEC B64/HEX` | Codificação e decodificação Base64, Hexadecimal e URL |
| **Cripto & Encode** | `KEYGEN ENTROPY` | Geração criptograficamente segura de tokens 128-bit, 256-bit e URL-safe |
| **Sistema** | `TELEMETRIA OS` | Informações do sistema operacional, arquitetura, CPU e runtime Python |

---

## 🎮 Controles e Navegação

| Tecla / Ação | Função |
| :--- | :--- |
| `W` `A` `S` `D` ou `↑` `↓` `←` `→` | Navegar entre os cards de módulos |
| `1` – `6` ou `Tab` | Alternar entre as categorias |
| `/` | Abrir barra de busca instantânea por nome, descrição ou tag |
| `Enter` ou `Espaço` | Executar o módulo selecionado |
| `S` / `T` *(na tela de resultado)* | Exportar relatório em `.txt` |
| `J` *(na tela de resultado)* | Exportar relatório em `.json` |
| `Q` ou `ESC` | Voltar / Sair do NyxTools |
| **Clique do Mouse** | Selecionar categorias ou abrir módulos diretamente |

---

## 🚀 Como Executar

### 1. Executando via Python
Certifique-se de ter o **Python 3.10+** instalado e execute em um terminal com suporte a cores ANSI (Windows Terminal, PowerShell ou Linux):

```bash
git clone [https://github.com/jotacyberdev/NyxTools.git](https://github.com/jotacyberdev/NyxTools.git)
cd NyxTools
python nyxtools.py