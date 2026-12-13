# Scan da Rede Local

**Versão atual: 2.0** · [ver versões](#versões)

Script em Python que audita a sua rede doméstica e gera um relatório gráfico (HTML/PDF).

Não precisa instalar nada: usa só a biblioteca padrão do Python.

![Exemplo do relatório gráfico](docs/relatorio-exemplo.png)

*Exemplo do relatório com dados fictícios.*

## O que ele faz

- Descobre o endereço do **roteador** (gateway) e o IP do seu computador
- Lista os **dispositivos conectados** (IP, MAC, nome e tipo provável)
- **Identifica cada aparelho** (v2.0): fabricante pelo MAC, nome e modelo anunciados pelo aparelho (mDNS/Bonjour), serviços (Chromecast, AirPlay, impressão...), sistema provável pelo TTL (Android, iOS, Windows) e marca (Samsung, Xiaomi, Motorola, Apple...)
- Verifica as **portas abertas** no roteador e em cada aparelho
- Mostra as **portas em uso no seu computador** e o programa responsável por cada uma
- Analisa as **redes Wi-Fi próximas**: canais, sinal, segurança, interferência na sua rede e sugestão de canal
- Gera **alertas de segurança**: câmeras expostas, portas sensíveis, redes abertas, rede falsa com o mesmo nome da sua (*evil twin*), programas de acesso remoto etc.
- Cria um **relatório gráfico** com cartões, tabelas e gráficos, com botão para salvar em PDF

## Requisitos

- Python 3.8 ou superior
- Windows (recomendado) ou Linux (precisa de `nmcli` e `ss` para as partes de Wi-Fi e portas locais)

## Como usar

```bash
python scan_rede_simples.py
```

No Windows, se o comando `python` não funcionar, use `py scan_rede_simples.py`.

| Opção          | O que faz                                        |
|----------------|--------------------------------------------------|
| `--rapido`     | verifica as portas apenas do roteador            |
| `--sem-wifi`   | pula a análise das redes Wi-Fi                   |
| `--sem-abrir`  | não abre o relatório no navegador ao terminar    |
| `--sem-internet` | não baixa a lista de fabricantes (usa a cópia guardada, se houver) |

Ao final, são gerados na pasta:

- `relatorio_rede_DATA.txt`: relatório em texto
- `relatorio_rede_DATA.html`: relatório gráfico, que abre no navegador. Clique em **"Salvar em PDF"** para gerar o PDF

### Windows 11: permissão de localização

Para listar as redes Wi-Fi, o Windows exige permissão de localização:
**Configurações > Privacidade e segurança > Localização >** ative *"Permitir que aplicativos da área de trabalho acessem sua localização"*.

### Lista de fabricantes

Na primeira execução, o script baixa a lista pública de fabricantes de placas de rede (do projeto [Wireshark](https://www.wireshark.org/) ou do IEEE) e guarda uma cópia em `~/.scan_rede`. Ela é atualizada a cada 90 dias. Nenhum dado da sua rede é enviado.

### Limites da identificação

- Celulares modernos usam **MAC privado** (aleatório), que esconde o fabricante. Nesses casos a identificação depende do nome e dos serviços que o aparelho anuncia, e às vezes só dá para saber que é um celular.
- O modelo exato só aparece quando o próprio aparelho o informa (comum em iPhones e Macs).
- O script **não mostra os sites que os aparelhos acessam**: esse tráfego não passa pelo seu computador, e interceptar a comunicação de terceiros sem consentimento é crime (Lei 9.296/96, art. 10). Para acompanhar os seus próprios aparelhos, use um DNS com painel, como NextDNS, AdGuard DNS ou Pi-hole.

## Versões

| Versão | O que mudou | Onde |
|--------|-------------|------|
| **2.0** | Identificação dos aparelhos: fabricante, marca, sistema, modelo e serviços | branch [`main`](https://github.com/vinic777/scan-rede/tree/main) |
| **1.0** | Scan da rede, portas, redes Wi-Fi e relatório gráfico em HTML/PDF | branch [`v1`](https://github.com/vinic777/scan-rede/tree/v1) |

## Aviso

Use apenas em redes que são suas ou que você tem autorização para analisar.
Os relatórios contêm dados da sua rede (IPs, MACs, nome do Wi-Fi): **não publique esses arquivos**.

## Licença

Distribuído sob a licença MIT. Veja o arquivo [LICENSE](LICENSE).

## Autor

Vinicius Loiola Beserra: [@vinic777](https://github.com/vinic777)
