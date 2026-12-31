-- kurohead 底层库洛账号托管基线表结构（SQLite STRICT，统一支持国服库街区与国际服启动器 SDK）
-- 直接绑定 Nuono 内部 64 位 user_id，零指向 nuono_* 核心表的 SQL 硬外键，时间列统一 *_at_ms（INTEGER）。

CREATE TABLE kuro_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT CHECK (id > 0),
    user_id INTEGER NOT NULL CHECK (user_id > 0),
    region TEXT NOT NULL DEFAULT 'cn' CHECK (region IN ('cn', 'overseas')),
    kuro_user_id TEXT NOT NULL CHECK (length(kuro_user_id) BETWEEN 1 AND 128),
    display_name TEXT,
    token_secret_key TEXT NOT NULL CHECK (length(token_secret_key) BETWEEN 1 AND 256),
    did_secret_key TEXT NOT NULL CHECK (length(did_secret_key) BETWEEN 1 AND 256),
    auto_token_secret_key TEXT CHECK (auto_token_secret_key IS NULL OR length(auto_token_secret_key) BETWEEN 1 AND 256),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'invalid')),
    last_verified_at_ms INTEGER,
    invalidated_at_ms INTEGER,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE (user_id, kuro_user_id),
    CHECK ((region = 'cn' AND auto_token_secret_key IS NULL) OR (region = 'overseas' AND auto_token_secret_key IS NOT NULL))
) STRICT;

CREATE INDEX kuro_accounts_user_status ON kuro_accounts (user_id, status, updated_at_ms);
