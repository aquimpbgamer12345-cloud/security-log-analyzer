# Security Log Analyzer

Sistema de detecção de anomalias em logs de acesso, combinando análise
estatística (z-score com numpy), geolocalização (geopy) para identificar
login em localizações fisicamente incompatíveis, e visualização interativa
em Jupyter/Plotly.

Inclui também uma versão alternativa com classificação via LLM (Claude AI).

## Tecnologias
- **Python** — coleta, orquestração e regras de detecção
- **SQL Server** — armazenamento de usuários, logs e análises geradas
- **numpy** — estatística (z-score de horário de acesso por usuário)
- **geopy** — geocodificação e cálculo de distância/velocidade entre logins
  (detecção de "viagem impossível")
- **pandas + Plotly + JupyterLab** — análise exploratória interativa
- **Claude AI (API Anthropic)** *(versão alternativa)* — classificação via LLM

## Arquivos do projeto

| Arquivo | Descrição |
|---|---|
| `schema.sql` | Cria o banco `LogAnalyzer_IA` com as tabelas `Usuarios`, `LogsAcesso` e `AnalisesIA`, já com dados de exemplo |
| `expandir_dados.sql` | Adiciona mais usuários e ~120 eventos de log simulados (opcional, para um dataset maior) |
| `log_analyzer_estatistico.py` | Classificação **sem IA** — só regras estatísticas com numpy (z-score, IP/local novo, falhas seguidas) |
| `log_analyzer_completo.py` | Versão completa: estatística (numpy) **+ detecção de viagem impossível (geopy)** |
| `log_analyzer_ia.py` | Versão alternativa que usa a API do Claude para classificar cada evento |
| `analise_exploratoria.ipynb` | Notebook Jupyter com gráficos interativos (Plotly) sobre os resultados |
| `requirements_estatistico.txt` | Dependências da versão só estatística |
| `requirements_completo.txt` | Dependências da versão completa (numpy + geopy + Jupyter + Plotly) |
| `requirements.txt` | Dependências da versão com Claude AI |

## Como funciona
1. `schema.sql` cria as tabelas e insere logs de exemplo, incluindo padrões
   suspeitos (login fora do horário/local usual, múltiplas falhas de login
   em sequência).
2. `log_analyzer_completo.py`:
   - Busca logs ainda não analisados
   - Calcula o padrão histórico de horário, IP e localização de cada usuário (numpy)
   - Compara o login atual com o login válido anterior do mesmo usuário e
     calcula se a distância percorrida é fisicamente possível no tempo
     decorrido (geopy) — sinal forte de conta comprometida
   - Classifica como **Normal**, **Suspeito** ou **Crítico**, com severidade (1–5)
     e justificativa detalhada
   - Grava o resultado na tabela `AnalisesIA`
3. `analise_exploratoria.ipynb` conecta no mesmo banco e gera gráficos
   interativos sobre os resultados (distribuição de classificações, usuários
   com mais alertas, linha do tempo de severidade, por departamento).

## Como rodar
```bash
pip install -r requirements_completo.txt
```
1. Execute `schema.sql` (e opcionalmente `expandir_dados.sql`) no seu SQL Server / LocalDB
2. Rode:
```bash
python log_analyzer_completo.py
```
3. Explore os resultados:
```bash
jupyter lab
```
e abra `analise_exploratoria.ipynb`

## Próximos passos sugeridos
- Conectar o resultado a um dashboard Power BI (alertas por severidade,
  usuário, IP, linha do tempo)
- Adicionar mais regras de correlação (ex: acesso a múltiplos arquivos
  sensíveis em curto intervalo)
- Enviar alertas críticos por e-mail/Slack automaticamente

## Autor
Aquim Oliveira — Estudante de ADS (UNIP)
