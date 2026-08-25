package sync

import (
	"context"
	"time"

	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/pkg/store"
)

type Service struct {
	store store.Store
}

func NewService(st store.Store) *Service {
	return &Service{store: st}
}

func (s *Service) Delta(ctx context.Context, since time.Time) (*models.SyncDelta, error) {
	folders, err := s.store.ListFoldersSince(ctx, since)
	if err != nil {
		return nil, err
	}
	items, err := s.store.ListItemsSince(ctx, since)
	if err != nil {
		return nil, err
	}
	orgs, err := s.store.ListOrganizations(ctx)
	if err != nil {
		return nil, err
	}
	groups := []models.Group{}
	if len(orgs) > 0 {
		groups, err = s.store.ListGroups(ctx, orgs[0].ID)
		if err != nil {
			return nil, err
		}
	}
	return &models.SyncDelta{
		Organizations: orgs,
		Folders:       folders,
		Items:         items,
		Groups:        groups,
		Since:         since,
		ServerTime:    time.Now().UTC(),
	}, nil
}

func (s *Service) PushOutbox(ctx context.Context, entries []models.ItemOutboxEntry) error {
	return s.store.FlushItemOutbox(ctx, entries)
}
