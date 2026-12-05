package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	appauth "postlane/internal/application/auth"
	appidentity "postlane/internal/application/identity"
	domainidentity "postlane/internal/domain/identity"
)

const bootstrapAdvisoryLockID int64 = 0x4d41494c424f4f54 // "MAILBOOT"

var (
	_ appidentity.Repository       = (*IdentityRepository)(nil)
	_ appauth.CredentialRepository = (*IdentityRepository)(nil)
)

type IdentityRepository struct {
	pool *pgxpool.Pool
}

func NewIdentityRepository(pool *pgxpool.Pool) *IdentityRepository {
	return &IdentityRepository{pool: pool}
}

func (r *IdentityRepository) BootstrapAccountWithAddress(
	ctx context.Context,
	username string,
	displayName string,
	passwordHash string,
	localPart string,
) (domainidentity.Account, domainidentity.Address, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("begin bootstrap account: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, bootstrapAdvisoryLockID); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("lock bootstrap: %w", err)
	}

	var accountExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts)`).Scan(&accountExists); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("check bootstrap state: %w", err)
	}
	if accountExists {
		return domainidentity.Account{}, domainidentity.Address{}, domainidentity.ErrBootstrapAlreadyComplete
	}

	account, address, err := createAccountWithAddressTx(
		ctx,
		tx,
		username,
		displayName,
		passwordHash,
		domainidentity.RoleAdmin,
		domainidentity.KindUser,
		0,
		localPart,
	)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("commit bootstrap account: %w", err)
	}
	return account, address, nil
}

func (r *IdentityRepository) CreateAccountWithAddress(
	ctx context.Context,
	username string,
	displayName string,
	passwordHash string,
	role domainidentity.Role,
	kind domainidentity.Kind,
	messageTTL time.Duration,
	localPart string,
) (domainidentity.Account, domainidentity.Address, error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("begin create account: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Serialize normal account creation with first-admin bootstrap. This keeps
	// an empty installation from being populated through a non-bootstrap path
	// while bootstrap is concurrently deciding whether it is the first writer.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, bootstrapAdvisoryLockID); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("lock account creation: %w", err)
	}

	var bootstrapComplete bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accounts)`).Scan(&bootstrapComplete); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("check bootstrap state: %w", err)
	}
	if !bootstrapComplete {
		return domainidentity.Account{}, domainidentity.Address{}, domainidentity.ErrBootstrapRequired
	}

	account, address, err := createAccountWithAddressTx(
		ctx,
		tx,
		username,
		displayName,
		passwordHash,
		role,
		kind,
		messageTTL,
		localPart,
	)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, fmt.Errorf("commit create account: %w", err)
	}

	return account, address, nil
}

func createAccountWithAddressTx(
	ctx context.Context,
	tx pgx.Tx,
	username string,
	displayName string,
	passwordHash string,
	role domainidentity.Role,
	kind domainidentity.Kind,
	messageTTL time.Duration,
	localPart string,
) (domainidentity.Account, domainidentity.Address, error) {
	var account domainidentity.Account
	var roleText, kindText, statusText string
	var ttlSeconds int64
	err := tx.QueryRow(ctx, `
		INSERT INTO accounts (username, display_name, password_hash, role, kind, message_ttl_seconds)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6::int, 0))
		RETURNING id::text, username, display_name, role, kind, status, COALESCE(message_ttl_seconds, 0), created_at, updated_at
	`, username, displayName, passwordHash, string(role), string(kind), int(messageTTL/time.Second)).Scan(
		&account.ID,
		&account.Username,
		&account.DisplayName,
		&roleText,
		&kindText,
		&statusText,
		&ttlSeconds,
		&account.CreatedAt,
		&account.UpdatedAt,
	)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, mapPostgresError(err)
	}
	account.Role = domainidentity.Role(roleText)
	account.Kind = domainidentity.Kind(kindText)
	account.MessageTTL = time.Duration(ttlSeconds) * time.Second
	account.Status = domainidentity.Status(statusText)

	var address domainidentity.Address
	err = tx.QueryRow(ctx, `
		INSERT INTO addresses (local_part)
		VALUES ($1)
		RETURNING id::text, local_part, enabled, created_at, updated_at
	`, localPart).Scan(
		&address.ID,
		&address.LocalPart,
		&address.Enabled,
		&address.CreatedAt,
		&address.UpdatedAt,
	)
	if err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, mapPostgresError(err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO account_addresses (
			account_id,
			address_id,
			can_receive,
			can_send,
			is_default_sender
		)
		VALUES ($1::uuid, $2::uuid, TRUE, TRUE, TRUE)
	`, account.ID, address.ID); err != nil {
		return domainidentity.Account{}, domainidentity.Address{}, mapPostgresError(err)
	}

	return account, address, nil
}

func (r *IdentityRepository) ListAccounts(ctx context.Context) ([]domainidentity.Account, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT id::text, username, display_name, role, kind, status, COALESCE(message_ttl_seconds, 0), created_at, updated_at
		FROM accounts
		ORDER BY username
	`)
	if err != nil {
		return nil, fmt.Errorf("query accounts: %w", err)
	}
	defer rows.Close()

	var accounts []domainidentity.Account
	for rows.Next() {
		var account domainidentity.Account
		var roleText, kindText, statusText string
		var ttlSeconds int64
		if err := rows.Scan(
			&account.ID,
			&account.Username,
			&account.DisplayName,
			&roleText,
			&kindText,
			&statusText,
			&ttlSeconds,
			&account.CreatedAt,
			&account.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan account: %w", err)
		}
		account.Role = domainidentity.Role(roleText)
		account.Kind = domainidentity.Kind(kindText)
		account.MessageTTL = time.Duration(ttlSeconds) * time.Second
		account.Status = domainidentity.Status(statusText)
		accounts = append(accounts, account)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate accounts: %w", err)
	}

	return accounts, nil
}

func (r *IdentityRepository) FindAccountByUsername(ctx context.Context, username string) (domainidentity.Account, error) {
	var account domainidentity.Account
	var roleText, kindText, statusText string
	var ttlSeconds int64
	err := r.pool.QueryRow(ctx, `
		SELECT id::text, username, display_name, role, kind, status, COALESCE(message_ttl_seconds, 0), created_at, updated_at
		FROM accounts
		WHERE username = $1
	`, username).Scan(
		&account.ID,
		&account.Username,
		&account.DisplayName,
		&roleText,
		&kindText,
		&statusText,
		&ttlSeconds,
		&account.CreatedAt,
		&account.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domainidentity.Account{}, domainidentity.ErrAccountNotFound
	}
	if err != nil {
		return domainidentity.Account{}, fmt.Errorf("find account: %w", err)
	}
	account.Role = domainidentity.Role(roleText)
	account.Kind = domainidentity.Kind(kindText)
	account.MessageTTL = time.Duration(ttlSeconds) * time.Second
	account.Status = domainidentity.Status(statusText)
	return account, nil
}

func (r *IdentityRepository) FindCredentialsByUsername(ctx context.Context, username string) (domainidentity.Credentials, error) {
	var result domainidentity.Credentials
	var roleText, kindText, statusText string
	var ttlSeconds int64
	err := r.pool.QueryRow(ctx, `
		SELECT
			id::text,
			username,
			display_name,
			role,
			kind,
			status,
			COALESCE(message_ttl_seconds, 0),
			created_at,
			updated_at,
			password_hash,
			credential_version
		FROM accounts
		WHERE username = $1
	`, username).Scan(
		&result.Account.ID,
		&result.Account.Username,
		&result.Account.DisplayName,
		&roleText,
		&kindText,
		&statusText,
		&ttlSeconds,
		&result.Account.CreatedAt,
		&result.Account.UpdatedAt,
		&result.PasswordHash,
		&result.CredentialVersion,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return domainidentity.Credentials{}, domainidentity.ErrAccountNotFound
	}
	if err != nil {
		return domainidentity.Credentials{}, fmt.Errorf("find credentials: %w", err)
	}
	result.Account.Role = domainidentity.Role(roleText)
	result.Account.Kind = domainidentity.Kind(kindText)
	result.Account.MessageTTL = time.Duration(ttlSeconds) * time.Second
	result.Account.Status = domainidentity.Status(statusText)
	return result, nil
}

func (r *IdentityRepository) SetAccountStatus(ctx context.Context, username string, status domainidentity.Status) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin account status update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var accountID string
	err = tx.QueryRow(ctx, `
		UPDATE accounts
		SET status = $2, updated_at = now()
		WHERE username = $1
		RETURNING id::text
	`, username, string(status)).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domainidentity.ErrAccountNotFound
	}
	if err != nil {
		return fmt.Errorf("set account status: %w", err)
	}
	if status == domainidentity.StatusDisabled {
		if _, err := tx.Exec(ctx, `
			UPDATE web_sessions
			SET revoked_at = now()
			WHERE account_id = $1::uuid AND revoked_at IS NULL
		`, accountID); err != nil {
			return fmt.Errorf("revoke sessions for disabled account: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit account status update: %w", err)
	}
	return nil
}

func (r *IdentityRepository) UpdatePasswordHash(ctx context.Context, username, passwordHash string) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE accounts
		SET password_hash = $2, credential_version = credential_version + 1, updated_at = now()
		WHERE username = $1
	`, username, passwordHash)
	if err != nil {
		return fmt.Errorf("update password hash: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domainidentity.ErrAccountNotFound
	}
	return nil
}

// UpdatePasswordHashIfCurrent performs opportunistic password rehashing as a
// compare-and-swap. If another request intentionally reset the password after
// authentication, the stale rehash must not overwrite that newer credential.
func (r *IdentityRepository) UpdatePasswordHashIfCurrent(ctx context.Context, username, currentHash, passwordHash string) error {
	_, err := r.pool.Exec(ctx, `
		UPDATE accounts
		SET password_hash = $3, updated_at = now()
		WHERE username = $1 AND password_hash = $2
	`, username, currentHash, passwordHash)
	if err != nil {
		return fmt.Errorf("conditionally update password hash: %w", err)
	}
	// Zero rows is expected when the credential changed concurrently. The
	// rehash is only maintenance and must never overwrite or fail a real reset.
	return nil
}

func (r *IdentityRepository) UpdatePasswordHashAndRevokeSessions(ctx context.Context, username, passwordHash string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin password update: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var accountID string
	err = tx.QueryRow(ctx, `
		UPDATE accounts
		SET password_hash = $2, credential_version = credential_version + 1, updated_at = now()
		WHERE username = $1
		RETURNING id::text
	`, username, passwordHash).Scan(&accountID)
	if errors.Is(err, pgx.ErrNoRows) {
		return domainidentity.ErrAccountNotFound
	}
	if err != nil {
		return fmt.Errorf("update password hash: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		UPDATE web_sessions
		SET revoked_at = now()
		WHERE account_id = $1::uuid AND revoked_at IS NULL
	`, accountID); err != nil {
		return fmt.Errorf("revoke sessions after password change: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit password update: %w", err)
	}
	return nil
}

func (r *IdentityRepository) CreateAddress(ctx context.Context, localPart string) (domainidentity.Address, error) {
	var address domainidentity.Address
	err := r.pool.QueryRow(ctx, `
		INSERT INTO addresses (local_part)
		VALUES ($1)
		RETURNING id::text, local_part, enabled, created_at, updated_at
	`, localPart).Scan(
		&address.ID,
		&address.LocalPart,
		&address.Enabled,
		&address.CreatedAt,
		&address.UpdatedAt,
	)
	if err != nil {
		return domainidentity.Address{}, mapPostgresError(err)
	}
	return address, nil
}

func (r *IdentityRepository) SetAddressEnabled(ctx context.Context, localPart string, enabled bool) error {
	tag, err := r.pool.Exec(ctx, `
		UPDATE addresses
		SET enabled = $2, updated_at = now()
		WHERE local_part = $1
	`, localPart, enabled)
	if err != nil {
		return fmt.Errorf("set address enabled: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domainidentity.ErrAddressNotFound
	}
	return nil
}

func (r *IdentityRepository) DeleteAddress(ctx context.Context, localPart string, force bool) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete address: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var addressID string
	if err := tx.QueryRow(ctx, `
		SELECT id::text
		FROM addresses
		WHERE local_part = $1
		FOR UPDATE
	`, localPart).Scan(&addressID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domainidentity.ErrAddressNotFound
		}
		return fmt.Errorf("lock address for deletion: %w", err)
	}

	if !force {
		var count int64
		if err := tx.QueryRow(ctx, `
			SELECT count(*)
			FROM account_addresses
			WHERE address_id = $1::uuid
		`, addressID).Scan(&count); err != nil {
			return fmt.Errorf("count address assignments: %w", err)
		}
		if count > 0 {
			return domainidentity.ErrAddressInUse
		}
	}

	if _, err := tx.Exec(ctx, `DELETE FROM addresses WHERE id = $1::uuid`, addressID); err != nil {
		return fmt.Errorf("delete address: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit delete address: %w", err)
	}
	return nil
}

func (r *IdentityRepository) ListAddressBindings(ctx context.Context) ([]domainidentity.AddressBinding, error) {
	rows, err := r.pool.Query(ctx, `
		SELECT
			a.id::text,
			a.local_part,
			a.enabled,
			a.created_at,
			a.updated_at,
			COALESCE(ac.id::text, ''),
			COALESCE(ac.username, ''),
			COALESCE(aa.can_receive, FALSE),
			COALESCE(aa.can_send, FALSE),
			COALESCE(aa.is_default_sender, FALSE)
		FROM addresses a
		LEFT JOIN account_addresses aa ON aa.address_id = a.id
		LEFT JOIN accounts ac ON ac.id = aa.account_id
		ORDER BY a.local_part, ac.username
	`)
	if err != nil {
		return nil, fmt.Errorf("query address bindings: %w", err)
	}
	defer rows.Close()

	var bindings []domainidentity.AddressBinding
	for rows.Next() {
		var binding domainidentity.AddressBinding
		if err := rows.Scan(
			&binding.Address.ID,
			&binding.Address.LocalPart,
			&binding.Address.Enabled,
			&binding.Address.CreatedAt,
			&binding.Address.UpdatedAt,
			&binding.AccountID,
			&binding.AccountUsername,
			&binding.CanReceive,
			&binding.CanSend,
			&binding.IsDefaultSender,
		); err != nil {
			return nil, fmt.Errorf("scan address binding: %w", err)
		}
		bindings = append(bindings, binding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate address bindings: %w", err)
	}

	return bindings, nil
}

func (r *IdentityRepository) AssignAddress(
	ctx context.Context,
	localPart string,
	username string,
	canReceive bool,
	canSend bool,
	isDefaultSender bool,
) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin assign address: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var accountID string
	if err := tx.QueryRow(ctx, `
		SELECT id::text
		FROM accounts
		WHERE username = $1
		FOR UPDATE
	`, username).Scan(&accountID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domainidentity.ErrAccountNotFound
		}
		return fmt.Errorf("find assignment account: %w", err)
	}

	var addressID string
	if err := tx.QueryRow(ctx, `
		SELECT id::text
		FROM addresses
		WHERE local_part = $1
		FOR UPDATE
	`, localPart).Scan(&addressID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domainidentity.ErrAddressNotFound
		}
		return fmt.Errorf("find assignment address: %w", err)
	}

	if isDefaultSender {
		if _, err := tx.Exec(ctx, `
			UPDATE account_addresses
			SET is_default_sender = FALSE, updated_at = now()
			WHERE account_id = $1::uuid AND is_default_sender = TRUE
		`, accountID); err != nil {
			return fmt.Errorf("clear previous default sender: %w", err)
		}
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO account_addresses (
			account_id,
			address_id,
			can_receive,
			can_send,
			is_default_sender
		)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5)
		ON CONFLICT (account_id, address_id)
		DO UPDATE SET
			can_receive = EXCLUDED.can_receive,
			can_send = EXCLUDED.can_send,
			is_default_sender = EXCLUDED.is_default_sender,
			updated_at = now()
	`, accountID, addressID, canReceive, canSend, isDefaultSender); err != nil {
		return mapPostgresError(err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit assign address: %w", err)
	}
	return nil
}

func (r *IdentityRepository) UnassignAddress(ctx context.Context, localPart, username string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin unassign address: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var accountID string
	if err := tx.QueryRow(ctx, `
		SELECT id::text
		FROM accounts
		WHERE username = $1
		FOR UPDATE
	`, username).Scan(&accountID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domainidentity.ErrAccountNotFound
		}
		return fmt.Errorf("find unassignment account: %w", err)
	}

	var addressID string
	if err := tx.QueryRow(ctx, `
		SELECT id::text
		FROM addresses
		WHERE local_part = $1
		FOR UPDATE
	`, localPart).Scan(&addressID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return domainidentity.ErrAddressNotFound
		}
		return fmt.Errorf("find unassignment address: %w", err)
	}

	tag, err := tx.Exec(ctx, `
		DELETE FROM account_addresses
		WHERE account_id = $1::uuid AND address_id = $2::uuid
	`, accountID, addressID)
	if err != nil {
		return fmt.Errorf("unassign address: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return domainidentity.ErrAssignmentNotFound
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit unassign address: %w", err)
	}
	return nil
}

func mapPostgresError(err error) error {
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		return err
	}

	if pgErr.Code == "23505" {
		switch pgErr.ConstraintName {
		case "accounts_username_key":
			return domainidentity.ErrUsernameConflict
		case "addresses_local_part_key":
			return domainidentity.ErrAddressConflict
		}
	}

	return err
}
