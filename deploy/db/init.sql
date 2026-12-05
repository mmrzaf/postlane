-- Creates the Postlane role and database on the shared PostgreSQL server.
-- Idempotent: rerun it after rotating the password.
--
--   set -a; . ./.env; set +a
--   docker exec -i -e PGPASSWORD="$(docker exec postgres printenv POSTGRES_PASSWORD)" postgres \
--     psql -U postgres -v ON_ERROR_STOP=1 \
--     -v db=postlane -v user=postlane -v password="$POSTLANE_DB_PASSWORD" \
--     < db/init.sql
SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'user', :'password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'user') \gexec
SELECT format('ALTER ROLE %I PASSWORD %L', :'user', :'password') \gexec
SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'user')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'db') \gexec
