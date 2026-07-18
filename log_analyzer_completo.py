import pyodbc
import numpy as np
from datetime import datetime
from geopy.geocoders import Nominatim
from geopy.distance import geodesic
import time

# =============================================================
# Analisador de Logs — versão COMPLETA
# numpy (estatística de horário/IP/localização) + geopy (viagem impossível)
# Sem chamadas de API de IA — 100% baseado em regras e geografia.
# =============================================================

# ── Conexão com o banco de dados ──────────────────────────────────────────────
conn = pyodbc.connect(
    'DRIVER={ODBC Driver 17 for SQL Server};'
    'SERVER=(localdb)\\MSSQLLocalDB;'
    'DATABASE=LogAnalyzer_IA;'
    'Trusted_Connection=yes;'
)
cursor = conn.cursor()

# ── Geocoder (geopy) ───────────────────────────────────────────────────────────
geolocator = Nominatim(user_agent="log_analyzer_ia_aquim")
CACHE_COORDENADAS = {}  # evita geocodificar a mesma cidade várias vezes

LIMITE_ZSCORE_HORARIO = 2.0
LIMITE_FALHAS_SEGUIDAS = 3
VELOCIDADE_MAXIMA_KMH = 900  # velocidade de avião comercial ~ 900 km/h


def geocodificar(local: str):
    """
    Converte o nome de uma localização (ex: 'Campinas/SP') em (latitude, longitude),
    usando cache para não repetir chamadas ao geopy para o mesmo lugar.
    """
    if not local or local == "Local Desconhecido":
        return None

    if local in CACHE_COORDENADAS:
        return CACHE_COORDENADAS[local]

    try:
        resultado = geolocator.geocode(local, timeout=10)
        time.sleep(1)  # respeita o limite de 1 requisição/segundo do Nominatim
        if resultado:
            coords = (resultado.latitude, resultado.longitude)
            CACHE_COORDENADAS[local] = coords
            return coords
    except Exception as e:
        print(f"     ⚠️  Não foi possível geocodificar '{local}': {e}")

    CACHE_COORDENADAS[local] = None
    return None


def buscar_historico_sucesso(usuario_id: int):
    """Logins bem-sucedidos anteriores do usuário, em ordem cronológica."""
    cursor.execute("""
        SELECT log_id, data_hora, endereco_ip, localizacao
        FROM LogsAcesso
        WHERE usuario_id = ? AND tipo_evento = 'Login' AND sucesso = 1
        ORDER BY data_hora
    """, usuario_id)
    return cursor.fetchall()


def calcular_estatisticas_horario(historico) -> dict:
    """Média e desvio-padrão dos horários de login do usuário (numpy)."""
    if len(historico) < 3:
        return {"media": 13.5, "desvio": 3.0, "ips_conhecidos": set(), "locais_conhecidos": set()}

    horas = np.array([h.data_hora.hour + h.data_hora.minute / 60 for h in historico])
    return {
        "media": float(np.mean(horas)),
        "desvio": float(np.std(horas)) if np.std(horas) > 0 else 1.0,
        "ips_conhecidos": {h.endereco_ip for h in historico},
        "locais_conhecidos": {h.localizacao for h in historico},
    }


def calcular_zscore(hora_evento: float, media: float, desvio: float) -> float:
    return abs((hora_evento - media) / desvio)


def contar_falhas_recentes(usuario_id: int, log_id_atual: int) -> int:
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


def verificar_viagem_impossivel(log, historico):
    """
    Compara este login com o login bem-sucedido anterior do mesmo usuário.
    Se a distância geográfica implicar velocidade de deslocamento maior que
    a de um avião comercial, é fisicamente impossível — forte indício de
    conta comprometida.
    """
    if log.tipo_evento != "Login" or not log.sucesso:
        return None

    anteriores = [h for h in historico if h.data_hora < log.data_hora]
    if not anteriores:
        return None

    evento_anterior = anteriores[-1]  # login válido mais recente antes deste

    coord_anterior = geocodificar(evento_anterior.localizacao)
    coord_atual = geocodificar(log.localizacao)

    if not coord_anterior or not coord_atual:
        return None  # não deu pra geocodificar uma das duas localizações

    distancia_km = geodesic(coord_anterior, coord_atual).km
    horas_decorridas = (log.data_hora - evento_anterior.data_hora).total_seconds() / 3600

    if horas_decorridas <= 0:
        return None

    velocidade_kmh = distancia_km / horas_decorridas

    if velocidade_kmh > VELOCIDADE_MAXIMA_KMH and distancia_km > 100:
        return {
            "distancia_km": round(distancia_km, 1),
            "horas": round(horas_decorridas, 2),
            "velocidade_kmh": round(velocidade_kmh, 1),
            "local_anterior": evento_anterior.localizacao,
        }
    return None


def classificar_evento(log, stats, historico) -> dict:
    """Combina as regras estatísticas (numpy) com a checagem de viagem impossível (geopy)."""
    motivos = []
    severidade = 1
    classificacao = "Normal"

    hora_evento = log.data_hora.hour + log.data_hora.minute / 60
    zscore = calcular_zscore(hora_evento, stats["media"], stats["desvio"])

    if zscore > LIMITE_ZSCORE_HORARIO:
        motivos.append(f"Horário incomum (z-score={zscore:.1f})")
        severidade = max(severidade, 3)
        classificacao = "Suspeito"

    if stats["ips_conhecidos"] and log.endereco_ip not in stats["ips_conhecidos"]:
        motivos.append("IP nunca utilizado por esse usuário")
        severidade = max(severidade, 3)
        classificacao = "Suspeito"

    if stats["locais_conhecidos"] and log.localizacao not in stats["locais_conhecidos"]:
        motivos.append("Localização fora do padrão do usuário")
        severidade = max(severidade, 4)
        classificacao = "Suspeito"

    if log.tipo_evento == "Falha_Login":
        falhas_seguidas = contar_falhas_recentes(log.usuario_id, log.log_id)
        if falhas_seguidas >= LIMITE_FALHAS_SEGUIDAS:
            motivos.append(f"{falhas_seguidas} falhas de login seguidas — possível força bruta")
            severidade = 5
            classificacao = "Crítico"

    # ── Checagem de viagem impossível (geopy) ──────────────────────────────
    viagem = verificar_viagem_impossivel(log, historico)
    if viagem:
        motivos.append(
            f"Viagem impossível: {viagem['distancia_km']} km de "
            f"'{viagem['local_anterior']}' em {viagem['horas']}h "
            f"({viagem['velocidade_kmh']} km/h) — indício forte de conta comprometida"
        )
        severidade = 5
        classificacao = "Crítico"

    if not motivos:
        motivos.append("Padrão de horário, IP, localização e geolocalização compatíveis com o histórico")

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


def processar_logs_recentes(horas: int = 24 * 30):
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

    print(f"\n{'='*72}")
    print(f"  ANALISADOR DE LOGS COMPLETO (numpy + geopy) — {datetime.now().strftime('%d/%m/%Y %H:%M')}")
    print(f"{'='*72}")
    print(f"  {len(logs)} evento(s) para analisar\n")

    cache_stats = {}
    cache_historico = {}

    for log in logs:
        if log.usuario_id not in cache_stats:
            historico = buscar_historico_sucesso(log.usuario_id)
            cache_stats[log.usuario_id] = calcular_estatisticas_horario(historico)
            cache_historico[log.usuario_id] = historico

        stats = cache_stats[log.usuario_id]
        historico = cache_historico[log.usuario_id]

        resultado = classificar_evento(log, stats, historico)
        salvar_analise(log.log_id, resultado)

        icone = {"Normal": "✅", "Suspeito": "⚠️", "Crítico": "🚨"}.get(resultado["classificacao"], "❔")
        print(f"{'─'*72}")
        print(f"  {icone} Log #{log.log_id} | {log.tipo_evento} | IP: {log.endereco_ip} | {log.data_hora}")
        print(f"     Classificação: {resultado['classificacao']} (severidade {resultado['severidade']}/5)")
        print(f"     Motivo: {resultado['justificativa']}")
        print()

    print(f"{'='*72}")
    print("  Processamento concluído! (nenhuma chamada de API de IA foi feita)")
    print(f"{'='*72}\n")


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
    processar_logs_recentes(horas=24 * 30)
    resumo_alertas()

    cursor.close()
    conn.close()
