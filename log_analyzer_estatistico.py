import pyodbc
import numpy as np
from datetime import datetime
from collections import defaultdict

# =============================================================
# Analisador de Logs — versão SEM IA (100% estatística com numpy)
# =============================================================
# Detecta anomalias comparando cada evento com o padrão histórico
# do próprio usuário, usando desvio padrão (z-score) e regras
# simples de contagem — sem custo de API.

# ── Conexão com o banco de dados ──────────────────────────────────────────────
conn = pyodbc.connect(
    'DRIVER={ODBC Driver 17 for SQL Server};'
    'SERVER=(localdb)\\MSSQLLocalDB;'
    'DATABASE=LogAnalyzer_IA;'
    'Trusted_Connection=yes;'
)
cursor = conn.cursor()

# Limite de z-score para considerar o horário do login incomum.
# z-score = quantos desvios-padrão o evento está da média histórica.
LIMITE_ZSCORE_HORARIO = 2.0

# Quantidade de falhas de login seguidas (mesmo usuário) para virar Crítico
LIMITE_FALHAS_SEGUIDAS = 3


def buscar_historico_sucesso(usuario_id: int):
    """
    Retorna os horários (hora do dia, 0-23) de logins bem-sucedidos
    anteriores do usuário — usado como base estatística do "comportamento normal".
    """
    cursor.execute("""
        SELECT data_hora, endereco_ip, localizacao
        FROM LogsAcesso
        WHERE usuario_id = ? AND tipo_evento = 'Login' AND sucesso = 1
        ORDER BY data_hora
    """, usuario_id)
    return cursor.fetchall()


def calcular_estatisticas_horario(historico) -> dict:
    """
    Usa numpy para calcular média e desvio-padrão dos horários de login
    do usuário. Se houver poucos dados, usa uma faixa padrão de horário comercial.
    """
    if len(historico) < 3:
        # Sem histórico suficiente: assume horário comercial padrão (9h-18h)
        return {"media": 13.5, "desvio": 3.0, "ips_conhecidos": set(), "locais_conhecidos": set()}

    horas = np.array([h.data_hora.hour + h.data_hora.minute / 60 for h in historico])
    ips_conhecidos = {h.endereco_ip for h in historico}
    locais_conhecidos = {h.localizacao for h in historico}

    return {
        "media": float(np.mean(horas)),
        "desvio": float(np.std(horas)) if np.std(horas) > 0 else 1.0,
        "ips_conhecidos": ips_conhecidos,
        "locais_conhecidos": locais_conhecidos,
    }


def calcular_zscore(hora_evento: float, media: float, desvio: float) -> float:
    """z-score = (valor - média) / desvio-padrão"""
    return abs((hora_evento - media) / desvio)


def contar_falhas_recentes(usuario_id: int, log_id_atual: int) -> int:
    """
    Conta quantas falhas de login em sequência (sem sucesso no meio)
    o usuário teve até este evento.
    """
    cursor.execute("""
        SELECT TOP 10 tipo_evento, sucesso
        FROM LogsAcesso
        WHERE usuario_id = ? AND log_id <= ?
        ORDER BY log_id DESC
    """, usuario_id, log_id_atual)

    falhas = 0
    for row in cursor.fetchall():
        if row.tipo_evento == 'Falha_Login':
            falhas += 1
        else:
            break
    return falhas


def classificar_evento_estatistico(log, stats) -> dict:
    """
    Classifica o evento usando regras estatísticas puras (numpy),
    sem chamar nenhuma IA.
    """
    motivos = []
    severidade = 1
    classificacao = "Normal"

    hora_evento = log.data_hora.hour + log.data_hora.minute / 60
    zscore = calcular_zscore(hora_evento, stats["media"], stats["desvio"])

    # Regra 1: horário incomum (z-score alto)
    if zscore > LIMITE_ZSCORE_HORARIO:
        motivos.append(f"Horário incomum (z-score={zscore:.1f}, fora do padrão do usuário)")
        severidade = max(severidade, 3)
        classificacao = "Suspeito"

    # Regra 2: IP nunca visto antes para esse usuário
    if stats["ips_conhecidos"] and log.endereco_ip not in stats["ips_conhecidos"]:
        motivos.append("IP nunca utilizado por esse usuário anteriormente")
        severidade = max(severidade, 3)
        classificacao = "Suspeito"

    # Regra 3: localização nunca vista antes
    if stats["locais_conhecidos"] and log.localizacao not in stats["locais_conhecidos"]:
        motivos.append("Localização geográfica fora do padrão do usuário")
        severidade = max(severidade, 4)
        classificacao = "Suspeito"

    # Regra 4: múltiplas falhas de login em sequência
    if log.tipo_evento == "Falha_Login":
        falhas_seguidas = contar_falhas_recentes(log.usuario_id, log.log_id)
        if falhas_seguidas >= LIMITE_FALHAS_SEGUIDAS:
            motivos.append(f"{falhas_seguidas} falhas de login seguidas — possível força bruta")
            severidade = 5
            classificacao = "Crítico"

    if not motivos:
        motivos.append("Padrão de horário, IP e localização compatíveis com o histórico do usuário")

    return {
        "classificacao": classificacao,
        "severidade": severidade,
        "justificativa": " | ".join(motivos),
        "zscore_horario": round(zscore, 2),
    }


def salvar_analise(log_id: int, resultado: dict):
    cursor.execute("""
        INSERT INTO AnalisesIA (log_id, classificacao, justificativa, severidade)
        VALUES (?, ?, ?, ?)
    """, log_id, resultado["classificacao"], resultado["justificativa"], resultado["severidade"])
    conn.commit()


def processar_logs_recentes(horas: int = 24):
    cursor.execute("""
        SELECT l.log_id, l.usuario_id, l.endereco_ip, l.tipo_evento,
               l.data_hora, l.dispositivo, l.localizacao, l.sucesso
        FROM LogsAcesso l
        LEFT JOIN AnalisesIA a ON l.log_id = a.log_id
        WHERE a.analise_id IS NULL
          AND l.data_hora >= DATEADD(HOUR, -?, GETDATE())
        ORDER BY l.data_hora ASC
    """, horas)

    logs = cursor.fetchall()

    if not logs:
        print("Nenhum log novo para analisar.")
        return

    print(f"\n{'='*70}")
    print(f"  ANALISADOR DE LOGS — ESTATÍSTICO (numpy, sem API) — {datetime.now().strftime('%d/%m/%Y %H:%M')}")
    print(f"{'='*70}")
    print(f"  {len(logs)} evento(s) para analisar\n")

    cache_stats = {}  # evita recalcular estatística do mesmo usuário várias vezes

    for log in logs:
        if log.usuario_id not in cache_stats:
            historico = buscar_historico_sucesso(log.usuario_id)
            cache_stats[log.usuario_id] = calcular_estatisticas_horario(historico)

        stats = cache_stats[log.usuario_id]
        resultado = classificar_evento_estatistico(log, stats)
        salvar_analise(log.log_id, resultado)

        icone = {"Normal": "✅", "Suspeito": "⚠️", "Crítico": "🚨"}.get(resultado["classificacao"], "❔")
        print(f"{'─'*70}")
        print(f"  {icone} Log #{log.log_id} | {log.tipo_evento} | IP: {log.endereco_ip} | {log.data_hora}")
        print(f"     Classificação: {resultado['classificacao']} (severidade {resultado['severidade']}/5)")
        print(f"     z-score horário: {resultado['zscore_horario']}")
        print(f"     Motivo: {resultado['justificativa']}")
        print()

    print(f"{'='*70}")
    print("  Processamento concluído! (nenhuma chamada de API foi feita)")
    print(f"{'='*70}\n")


def resumo_alertas():
    cursor.execute("""
        SELECT classificacao, COUNT(*) as total
        FROM AnalisesIA
        GROUP BY classificacao
        ORDER BY total DESC
    """)
    print("\n📊 Resumo de classificações:")
    for row in cursor.fetchall():
        print(f"   {row.classificacao}: {row.total}")


# ── Execução principal ────────────────────────────────────────────────────────
if __name__ == "__main__":
    processar_logs_recentes(horas=24 * 30)  # janela ampla p/ pegar os dados de exemplo
    resumo_alertas()

    cursor.close()
    conn.close()
