-- intelligence: copilot conversations, AI analysis and the RAG knowledge base.
-- Phase 3. The tables exist so the design is settled, but nothing uses them yet.
-- Needs the vector extension, which bootstrap.sql installs in public.

CREATE SCHEMA intelligence;
GRANT USAGE ON SCHEMA intelligence TO cspm_app, cspm_worker;

CREATE TABLE intelligence.ai_conversations (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  uuid NOT NULL REFERENCES organization.tenants (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL REFERENCES identity.users (id) ON DELETE CASCADE,
    finding_id uuid,
    title      text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE SET NULL (finding_id)
);
CREATE INDEX ON intelligence.ai_conversations (tenant_id, user_id, updated_at DESC);

CREATE TABLE intelligence.ai_messages (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid NOT NULL,
    conversation_id uuid NOT NULL,
    role            text NOT NULL CHECK (role IN ('user', 'assistant', 'tool')),
    content         jsonb NOT NULL,
    model           text,
    input_tokens    integer,
    output_tokens   integer,
    created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, conversation_id)
        REFERENCES intelligence.ai_conversations (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON intelligence.ai_messages (tenant_id, conversation_id, created_at);

-- Generated text about a finding. Always labelled with what produced it.
CREATE TABLE intelligence.ai_analysis (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id      uuid NOT NULL,
    finding_id     uuid NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('explanation', 'priority', 'remediation', 'correlation')),
    content        jsonb NOT NULL,
    model          text NOT NULL,
    prompt_version text NOT NULL,
    created_at     timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (tenant_id, finding_id)
        REFERENCES security.security_findings (tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX ON intelligence.ai_analysis (tenant_id, finding_id, kind, created_at DESC);

-- tenant_id NULL: general security knowledge that every tenant can search
CREATE TABLE intelligence.ai_knowledge_chunks (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       uuid REFERENCES organization.tenants (id) ON DELETE CASCADE,
    source          text NOT NULL,
    title           text NOT NULL,
    chunk_index     integer NOT NULL CHECK (chunk_index >= 0),
    content         text NOT NULL,
    metadata        jsonb NOT NULL DEFAULT '{}',
    -- Vectors from different models can't be compared, so filter on this. A
    -- model with another number of dimensions needs a migration.
    embedding_model text NOT NULL,
    embedding       public.vector(1024) NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE NULLS NOT DISTINCT (tenant_id, source, chunk_index, embedding_model)
);
CREATE INDEX ai_knowledge_chunks_embedding ON intelligence.ai_knowledge_chunks
    USING hnsw (embedding public.vector_cosine_ops);

---------------------------------------------------------------- row-level security

SELECT organization.protect_tenant_table(t) FROM unnest(ARRAY[
    'intelligence.ai_conversations', 'intelligence.ai_messages', 'intelligence.ai_analysis',
    'intelligence.ai_knowledge_chunks']::regclass[]) t;

-- Conversations are private to one person, even inside their organisation.
-- RESTRICTIVE: this must hold as well as the tenant policy.
CREATE POLICY own_conversations ON intelligence.ai_conversations AS RESTRICTIVE TO cspm_app
    USING (user_id = identity.current_user_id())
    WITH CHECK (user_id = identity.current_user_id());
CREATE POLICY own_messages ON intelligence.ai_messages AS RESTRICTIVE TO cspm_app
    USING (EXISTS (SELECT 1 FROM intelligence.ai_conversations c WHERE c.id = conversation_id))
    WITH CHECK (EXISTS (SELECT 1 FROM intelligence.ai_conversations c WHERE c.id = conversation_id));

-- Everyone can read shared knowledge. Only the owner login (seeding) writes it.
CREATE POLICY shared_knowledge ON intelligence.ai_knowledge_chunks FOR SELECT
    TO cspm_app, cspm_worker USING (tenant_id IS NULL);
CREATE POLICY seed_knowledge ON intelligence.ai_knowledge_chunks TO cspm_owner
    USING (tenant_id IS NULL) WITH CHECK (tenant_id IS NULL);

---------------------------------------------------------------- grants

GRANT SELECT, INSERT, DELETE ON intelligence.ai_conversations TO cspm_app;
GRANT UPDATE (title, updated_at) ON intelligence.ai_conversations TO cspm_app;
GRANT SELECT, INSERT ON intelligence.ai_messages TO cspm_app;
GRANT SELECT, INSERT ON intelligence.ai_analysis TO cspm_app, cspm_worker;
GRANT SELECT ON intelligence.ai_knowledge_chunks TO cspm_app;
GRANT SELECT, INSERT, DELETE ON intelligence.ai_knowledge_chunks TO cspm_worker;
