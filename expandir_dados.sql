-- =============================================================
-- Expansão dos dados de exemplo — mais usuários e mais volume de logs
-- Rode DEPOIS do schema.sql, no banco LogAnalyzer_IA
-- =============================================================

USE LogAnalyzer_IA;
GO

-- ── Novos usuários (total passa de 3 para 8) ──────────────────────────────────
-- IF NOT EXISTS evita duplicar caso você já tenha rodado essa parte antes
IF NOT EXISTS (SELECT 1 FROM Usuarios WHERE nome = 'Diego Almeida')
BEGIN
    INSERT INTO Usuarios (nome, departamento, cargo) VALUES
    ('Diego Almeida',   'TI',         'Analista'),
    ('Fernanda Lima',   'Vendas',     'Consultora'),
    ('Gabriel Rocha',   'TI',         'Suporte'),
    ('Helena Martins',  'Financeiro', 'Analista'),
    ('Igor Pereira',    'RH',         'Assistente');
END
GO

-- ── Geração de ~15 eventos por usuário (últimos 30 dias) ──────────────────────
-- A maioria dos eventos cai em horário comercial (8h-17h), IP e localização
-- habituais do usuário — simulando comportamento normal.
-- ~5% dos eventos saem do padrão de propósito (horário aleatório, IP novo,
-- localização desconhecida) para gerar anomalias que o z-score/regras detectam.

;WITH Numeros AS (
    SELECT TOP (15) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS n
    FROM sys.all_objects
)
INSERT INTO LogsAcesso (usuario_id, endereco_ip, tipo_evento, data_hora, dispositivo, localizacao, sucesso)
SELECT
    u.usuario_id,

    -- IP: normalmente o "de sempre" do usuário; raramente um IP novo (anomalia)
    CASE WHEN ABS(CHECKSUM(NEWID())) % 20 = 0
         THEN CONCAT('203.0.113.', ABS(CHECKSUM(NEWID())) % 255)
         ELSE CONCAT('192.168.1.', 10 + u.usuario_id)
    END AS endereco_ip,

    -- Tipo de evento: distribuição realista (login é o mais comum)
    CASE
        WHEN ABS(CHECKSUM(NEWID())) % 100 < 55 THEN 'Login'
        WHEN ABS(CHECKSUM(NEWID())) % 100 < 75 THEN 'Logout'
        WHEN ABS(CHECKSUM(NEWID())) % 100 < 92 THEN 'Acesso_Arquivo'
        ELSE 'Falha_Login'
    END AS tipo_evento,

    -- Data/hora: normalmente horário comercial (8h-17h) nos últimos 30 dias;
    -- raramente um horário totalmente aleatório (anomalia)
    DATEADD(
        MINUTE,
        CASE WHEN ABS(CHECKSUM(NEWID())) % 20 = 0
             THEN ABS(CHECKSUM(NEWID())) % 1440
             ELSE 480 + ABS(CHECKSUM(NEWID())) % 540
        END,
        DATEADD(DAY, -(ABS(CHECKSUM(NEWID())) % 30), CAST(CAST(GETDATE() AS DATE) AS DATETIME))
    ) AS data_hora,

    CONCAT('Device-', u.usuario_id, '-0', 1 + ABS(CHECKSUM(NEWID())) % 2) AS dispositivo,

    -- Localização: normalmente Campinas/SP; raramente desconhecida (anomalia)
    CASE WHEN ABS(CHECKSUM(NEWID())) % 20 = 0
         THEN 'Local Desconhecido'
         ELSE 'Campinas/SP'
    END AS localizacao,

    -- Sucesso: 90% dos eventos com sucesso
    CASE WHEN ABS(CHECKSUM(NEWID())) % 100 < 90 THEN 1 ELSE 0 END AS sucesso

FROM Numeros n
CROSS JOIN Usuarios u;
GO

-- ── Confirmação ────────────────────────────────────────────────────────────
SELECT COUNT(*) AS total_usuarios FROM Usuarios;
SELECT COUNT(*) AS total_logs FROM LogsAcesso;
GO
