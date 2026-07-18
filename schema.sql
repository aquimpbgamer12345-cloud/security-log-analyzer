-- =============================================================
-- Analisador de Logs com Detecção de Anomalias — Schema SQL Server
-- =============================================================

CREATE DATABASE LogAnalyzer_IA;
GO

USE LogAnalyzer_IA;
GO

-- Tabela de usuários (para simular ambiente corporativo)
CREATE TABLE Usuarios (
    usuario_id      INT IDENTITY(1,1) PRIMARY KEY,
    nome            VARCHAR(100) NOT NULL,
    departamento    VARCHAR(50),
    cargo           VARCHAR(50)
);
GO

-- Tabela principal de logs de acesso/autenticação
CREATE TABLE LogsAcesso (
    log_id          INT IDENTITY(1,1) PRIMARY KEY,
    usuario_id      INT NOT NULL,
    endereco_ip     VARCHAR(45) NOT NULL,
    tipo_evento     VARCHAR(30) NOT NULL,      -- 'Login', 'Logout', 'Falha_Login', 'Acesso_Arquivo', etc.
    data_hora       DATETIME NOT NULL DEFAULT GETDATE(),
    dispositivo     VARCHAR(100),
    localizacao     VARCHAR(100),
    sucesso         BIT NOT NULL,
    FOREIGN KEY (usuario_id) REFERENCES Usuarios(usuario_id)
);
GO

-- Tabela de classificações geradas pela IA
CREATE TABLE AnalisesIA (
    analise_id          INT IDENTITY(1,1) PRIMARY KEY,
    log_id              INT NOT NULL,
    classificacao       VARCHAR(20) NOT NULL,   -- 'Normal', 'Suspeito', 'Crítico'
    justificativa       TEXT,
    severidade          INT,                    -- 1 (baixa) a 5 (crítica)
    data_analise        DATETIME NOT NULL DEFAULT GETDATE(),
    FOREIGN KEY (log_id) REFERENCES LogsAcesso(log_id)
);
GO

-- Índices para consultas de performance
CREATE INDEX IX_LogsAcesso_DataHora ON LogsAcesso(data_hora);
CREATE INDEX IX_LogsAcesso_Usuario ON LogsAcesso(usuario_id);
CREATE INDEX IX_AnalisesIA_Severidade ON AnalisesIA(severidade);
GO

-- Dados de exemplo (usuários)
INSERT INTO Usuarios (nome, departamento, cargo) VALUES
('Ana Silva', 'TI', 'Analista'),
('Bruno Costa', 'Financeiro', 'Assistente'),
('Carla Souza', 'RH', 'Coordenadora');
GO

-- Dados de exemplo (logs — inclui padrões normais e suspeitos)
INSERT INTO LogsAcesso (usuario_id, endereco_ip, tipo_evento, data_hora, dispositivo, localizacao, sucesso) VALUES
(1, '192.168.1.10', 'Login', '2026-07-17 09:02:00', 'Notebook-TI-01', 'Campinas/SP', 1),
(2, '192.168.1.22', 'Login', '2026-07-17 08:55:00', 'Desktop-FIN-05', 'Campinas/SP', 1),
(3, '187.45.201.9',  'Login', '2026-07-17 03:14:00', 'Desconhecido', 'Moscou/Rússia', 1),   -- horário/local incomuns
(1, '192.168.1.10', 'Falha_Login', '2026-07-17 09:00:00', 'Notebook-TI-01', 'Campinas/SP', 0),
(2, '45.33.12.201', 'Falha_Login', '2026-07-17 23:47:00', 'Desconhecido', 'Desconhecida', 0),
(2, '45.33.12.201', 'Falha_Login', '2026-07-17 23:48:00', 'Desconhecido', 'Desconhecida', 0),
(2, '45.33.12.201', 'Falha_Login', '2026-07-17 23:49:00', 'Desconhecido', 'Desconhecida', 0);  -- múltiplas falhas seguidas
GO
