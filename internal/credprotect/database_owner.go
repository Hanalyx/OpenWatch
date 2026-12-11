package credprotect

import "github.com/jackc/pgx/v5/pgxpool"

// UsesPool reports the concrete database owner for trusted process composition.
// It exposes no database connection, account or admission permission.
func (s *Store) UsesPool(pool *pgxpool.Pool) bool {
	return s != nil && pool != nil && s.db == pool
}
