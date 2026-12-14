package store

import (
	"errors"
	"time"

	"nullpaste/internal/model"
)

// ErrStorageFull is returned by Create when the paste does not fit in the storage limit.
var ErrStorageFull = errors.New("storage limit reached")

type Store interface {
	// Create stores p unless the stored ciphertext would then exceed maxStorage bytes (0 = no limit)
	Create(p *model.Paste, maxStorage int64) (deleteToken string, err error)
	Get(id string) (*model.Paste, error)
	Delete(id string) error
	// Burn reports true for exactly one caller per paste
	Burn(id string) (bool, error)
	Sweep(before time.Time) (int, error)
	DeleteTokenValid(id, token string) bool
	Close() error
}
