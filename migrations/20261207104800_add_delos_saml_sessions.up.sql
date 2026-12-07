-- SAML Single Logout names a login by the assertion's NameID (and SessionIndex),
-- never by an Auth session id: this maps one back to the other. A PKCE login has
-- no session at the ACS yet, so the row starts on its flow state and moves to the
-- session at the code exchange.
create table if not exists {{ index .Options "Namespace" }}.delos_saml_sessions (
    id uuid primary key,
    sso_provider_id uuid not null references {{ index .Options "Namespace" }}.sso_providers(id) on delete cascade,
    session_id uuid unique references {{ index .Options "Namespace" }}.sessions(id) on delete cascade,
    flow_state_id uuid unique references {{ index .Options "Namespace" }}.flow_state(id) on delete cascade,
    name_id text not null check (length(name_id) between 1 and 1024),
    name_id_format text not null default '',
    name_qualifier text not null default '',
    sp_name_qualifier text not null default '',
    session_index text not null default '',
    created_at timestamptz not null default now(),
    check (session_id is not null or flow_state_id is not null)
);
create index if not exists delos_saml_sessions_provider_name_id_idx
    on {{ index .Options "Namespace" }}.delos_saml_sessions (sso_provider_id, name_id);
alter table {{ index .Options "Namespace" }}.delos_saml_sessions enable row level security;
revoke all on {{ index .Options "Namespace" }}.delos_saml_sessions from public;
