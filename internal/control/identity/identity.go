// Package identity persists accounts, credentials, projects and their authorization scopes.
package identity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/ai-builder/controller/internal/contract"
	"github.com/ai-builder/controller/internal/pgutil"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Repository struct{ pool *pgxpool.Pool }

func New(pool *pgxpool.Pool) *Repository { return &Repository{pool: pool} }

type User struct {
	ID          string `json:"id"`
	Email       string `json:"email"`
	Name        string `json:"name"`
	Avatar      string `json:"avatar,omitempty"`
	IsSiteAdmin bool   `json:"isSiteAdmin,omitempty"`
}

type AccountInput struct {
	Email, Name, Password string
}

type Profile struct {
	Name   string `json:"name"`
	Avatar string `json:"avatar,omitempty"`
}

func normalizedEmail(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || address.Name != "" || len(value) > 254 {
		return "", contract.NewProblem(400, "INVALID_REQUEST", "Enter a valid email address.")
	}
	return value, nil
}

func newAccount(input AccountInput) (User, string, error) {
	email, err := normalizedEmail(input.Email)
	if err != nil {
		return User{}, "", err
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || len(name) > 128 || !passwordValid(input.Password) {
		return User{}, "", contract.NewProblem(400, "INVALID_REQUEST", "Provide a display name and a password of 15 to 128 characters.")
	}
	hash, err := hashPassword(input.Password)
	return User{ID: "user_" + randomHex(16), Email: email, Name: name}, hash, err
}

func randomHex(size int) string {
	data := make([]byte, size)
	rand.Read(data)
	return hex.EncodeToString(data)
}

func tokenHash(secret string) string {
	digest := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(digest[:])
}

func insertUser(ctx context.Context, tx pgx.Tx, user User, hash string, now time.Time) error {
	result, err := tx.Exec(ctx, `INSERT INTO aib_cp_users(id,email,password_hash,is_site_admin,created_at,record)
        VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (email) DO NOTHING`,
		user.ID, user.Email, hash, user.IsSiteAdmin, now, Profile{Name: user.Name, Avatar: user.Avatar})
	if err == nil && result.RowsAffected() == 0 {
		return contract.NewProblem(409, "EMAIL_IN_USE", "An account already uses this email address.")
	}
	return err
}

func (r *Repository) BootstrapUserID(ctx context.Context) (string, error) {
	var id string
	err := r.pool.QueryRow(ctx, `SELECT user_id FROM aib_cp_bootstrap WHERE id=1`).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (r *Repository) Bootstrap(ctx context.Context, input AccountInput, now time.Time) (User, error) {
	user, hash, err := newAccount(input)
	if err != nil {
		return User{}, err
	}
	user.IsSiteAdmin = true
	err = pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		result, err := tx.Exec(ctx, `INSERT INTO aib_cp_bootstrap(id,user_id) VALUES (1,$1) ON CONFLICT (id) DO NOTHING`, user.ID)
		if err != nil {
			return err
		}
		if result.RowsAffected() == 0 {
			return contract.NewProblem(409, "ALREADY_INITIALIZED", "The Controller already has a bootstrap administrator.")
		}
		return insertUser(ctx, tx, user, hash, now)
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

func (r *Repository) Register(ctx context.Context, input AccountInput, invitationSecret string, now time.Time) (User, error) {
	user, hash, err := newAccount(input)
	if err != nil {
		return User{}, err
	}
	err = pgutil.Transact(ctx, r.pool, func(tx pgx.Tx) error {
		if err := insertUser(ctx, tx, user, hash, now); err != nil {
			return err
		}
		_, err := acceptInvite(ctx, tx, user.ID, user.Email, tokenHash(invitationSecret), now)
		return err
	})
	if err != nil {
		return User{}, err
	}
	return user, nil
}

func readUser(row pgx.Row) (User, string, error) {
	var user User
	var profile Profile
	var hash string
	err := row.Scan(&user.ID, &user.Email, &user.IsSiteAdmin, &profile, &hash)
	user.Name, user.Avatar = profile.Name, profile.Avatar
	return user, hash, err
}

func (r *Repository) User(ctx context.Context, id string) (User, error) {
	user, _, err := readUser(pgutil.Executor(ctx, r.pool).QueryRow(ctx, `SELECT id,email,is_site_admin,record,password_hash FROM aib_cp_users WHERE id=$1`, id))
	return user, notFound(err)
}

func (r *Repository) Login(ctx context.Context, email, password string, now, expires time.Time) (User, string, error) {
	email, err := normalizedEmail(email)
	if err != nil {
		return User{}, "", err
	}
	if len(password) > 1024 {
		return User{}, "", unauthorized()
	}
	user, hash, err := readUser(r.pool.QueryRow(ctx, `SELECT id,email,is_site_admin,record,password_hash FROM aib_cp_users WHERE email=$1`, email))
	if errors.Is(err, pgx.ErrNoRows) {
		_ = verifyPassword("pbkdf2-sha256$v1$600000$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", password)
		return User{}, "", contract.NewProblem(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
	}
	if err != nil {
		return User{}, "", err
	}
	if !verifyPassword(hash, password) {
		return User{}, "", contract.NewProblem(401, "INVALID_CREDENTIALS", "Email or password is incorrect.")
	}
	if !expires.After(now) {
		return User{}, "", contract.NewProblem(400, "INVALID_REQUEST", "Cookie expiry must be in the future.")
	}
	secret := "account_" + randomHex(32)
	result, err := r.pool.Exec(ctx, `INSERT INTO aib_cp_account_sessions(token_hash,user_id,expires_at)
        SELECT $1,id,$3 FROM aib_cp_users WHERE id=$2 AND password_hash=$4`, tokenHash(secret), user.ID, expires, hash)
	if err == nil && result.RowsAffected() == 0 {
		err = unauthorized()
	}
	if err != nil {
		return User{}, "", err
	}
	return user, secret, nil
}

func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return contract.NewProblem(404, "NOT_FOUND", "The requested record was not found.")
	}
	return err
}

func unauthorized() error {
	return contract.NewProblem(401, "UNAUTHORIZED", "A current account credential is required.")
}

func roleFor(ctx context.Context, db pgutil.DB, userID, projectID string) (Role, error) {
	var role Role
	err := db.QueryRow(ctx, `SELECT role FROM aib_cp_project_members WHERE project_id=$1 AND user_id=$2`, projectID, userID).Scan(&role)
	return role, notFound(err)
}
