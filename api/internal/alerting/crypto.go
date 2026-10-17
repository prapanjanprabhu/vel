// Package alerting manages notification channels and routes, fans incident events out into deliveries and
// delivers them with retries. Channel secrets (bot tokens, webhook URLs and signing secrets) are encrypted with
// the tenant's data key (envelope encryption, ADR-0008) and bound to their row, so a database dump alone reveals
// nothing and ciphertexts cannot be moved between channels or tenants.
package alerting

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/vel-app/vel/api/internal/envelope"
)

// aad binds a ciphertext to its tenant, table, column and row.
func aad(table, column string, tenantID, rowID uuid.UUID) []byte {
	return []byte(fmt.Sprintf("vel/v1|%s|%s|%s|%s", table, column, tenantID, rowID))
}

// loadDEK returns the tenant's data key and the id of the KEK that wraps it. Tenants created before keys
// were provisioned get one on first use.
func loadDEK(ctx context.Context, tx pgx.Tx, keys *envelope.Keyring, tenantID uuid.UUID) (*envelope.DEK, string, error) {
	var wrapped []byte
	if err := tx.QueryRow(ctx, `SELECT dek_wrapped FROM tenants WHERE id = $1`, tenantID).Scan(&wrapped); err != nil {
		return nil, "", err
	}
	if len(wrapped) == 0 {
		dek, w, err := keys.NewDEK(tenantID.String())
		if err != nil {
			return nil, "", err
		}
		tag, err := tx.Exec(ctx, `UPDATE tenants SET dek_wrapped = $2 WHERE id = $1 AND dek_wrapped IS NULL`, tenantID, w)
		if err != nil {
			return nil, "", err
		}
		if tag.RowsAffected() == 0 { // lost a race with another request: use the winner's key
			return loadDEK(ctx, tx, keys, tenantID)
		}
		id, _ := envelope.KeyIDOf(w)
		return dek, id, nil
	}
	dek, err := keys.UnwrapDEK(tenantID.String(), wrapped)
	if err != nil {
		return nil, "", errors.New("alerting: tenant data key cannot be unwrapped")
	}
	id, _ := envelope.KeyIDOf(wrapped)
	return dek, id, nil
}
