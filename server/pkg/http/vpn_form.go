package http

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/rhw/remotely/server/pkg/connect"
	"github.com/rhw/remotely/server/pkg/models"
	"github.com/rhw/remotely/server/web/templates"
)

func vpnSettingsFromForm(r *http.Request, existing json.RawMessage) models.VPNSettings {
	var old models.VPNSettings
	_ = json.Unmarshal(existing, &old)
	return connect.ParseVPNForm(r.FormValue("provider"), r.FormValue("config_name"), r.FormValue("vpn_config"), old)
}

func vpnHasConfig(s models.VPNSettings) bool {
	if strings.TrimSpace(s.ConfigText) != "" {
		return true
	}
	if strings.TrimSpace(s.PrivateKey) != "" && strings.TrimSpace(s.PeerPublicKey) != "" {
		return true
	}
	if s.Provider == "openvpn" && strings.TrimSpace(s.ConfigName) != "" {
		return true
	}
	return false
}

func vpnEditorFromItem(it *models.Item) templates.VPNEditor {
	ed := templates.VPNEditor{Provider: "wireguard"}
	if it == nil {
		return ed
	}
	var s models.VPNSettings
	_ = json.Unmarshal(it.Settings, &s)
	if s.Provider != "" {
		ed.Provider = s.Provider
	}
	ed.ConfigName = s.ConfigName
	ed.Endpoint = s.Endpoint
	ed.Addresses = strings.Join(s.Addresses, ", ")
	text := strings.TrimSpace(s.ConfigText)
	if text == "" && ed.Provider != "openvpn" {
		text = strings.TrimSpace(connect.FormatWireGuardConf(s))
	}
	ed.ConfigText = text
	ed.HasPrivateKey = strings.TrimSpace(s.PrivateKey) != "" || strings.Contains(text, "PrivateKey")
	return ed
}

func (h *Handlers) attachVPN(ctx context.Context, r *http.Request, folder *models.Folder, currentID *string) (*string, error) {
	mode := connect.NormalizeVPNMode(r.FormValue("vpn_mode"), models.VPNModeInherit)
	if mode != models.VPNModeSpecific {
		return nil, nil
	}
	var existing *models.Item
	if currentID != nil && *currentID != "" {
		it, err := h.store.GetItem(ctx, *currentID)
		if err == nil && it.Type == models.ItemTypeVPN {
			existing = it
		}
	}
	var old json.RawMessage
	if existing != nil {
		old = existing.Settings
	}
	s := vpnSettingsFromForm(r, old)
	if existing == nil && !vpnHasConfig(s) {
		return nil, fmt.Errorf("paste a WireGuard config (or choose inherit / none)")
	}
	raw, _ := json.Marshal(s)
	if existing != nil {
		raw = mergeVPNSecrets(existing.Settings, raw)
	}
	name := connect.CatalogVPNName(s.ConfigName)
	now := time.Now().UTC()
	if existing != nil {
		existing.Name = name
		existing.Settings = raw
		existing.FolderID = folder.ID
		existing.OrgID = folder.OrgID
		existing.OwnerUserID = folder.OwnerUserID
		if err := h.store.UpdateItem(ctx, existing); err != nil {
			return nil, err
		}
		h.enqueueItemUpsert(ctx, existing.ID)
		return &existing.ID, nil
	}
	item := &models.Item{
		ID: uuid.NewString(), OrgID: folder.OrgID, OwnerUserID: folder.OwnerUserID, FolderID: folder.ID,
		Name: name, Type: models.ItemTypeVPN, Settings: raw, VPNMode: models.VPNModeNone,
		RowVersion: 1, UpdatedAt: now, CreatedAt: now,
	}
	if err := h.store.CreateItem(ctx, item); err != nil {
		return nil, err
	}
	h.enqueueItemUpsert(ctx, item.ID)
	return &item.ID, nil
}

func (h *Handlers) bindFolderVPN(w http.ResponseWriter, r *http.Request, folder *models.Folder) bool {
	id, err := h.attachVPN(r.Context(), r, folder, folder.VPNItemID)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return false
	}
	folder.VPNItemID = nil
	if folder.VPNMode == models.VPNModeSpecific {
		folder.VPNItemID = id
	}
	return true
}

func (h *Handlers) bindItemVPN(w http.ResponseWriter, r *http.Request, item *models.Item) bool {
	if item.Type == models.ItemTypeVPN || item.Type == models.ItemTypeCredential || item.Type == models.ItemTypeSync {
		return true
	}
	folder, err := h.store.GetFolder(r.Context(), item.FolderID)
	if err != nil {
		http.Error(w, "forbidden", 403)
		return false
	}
	id, err := h.attachVPN(r.Context(), r, folder, item.VPNItemID)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return false
	}
	item.VPNItemID = nil
	if item.VPNMode == models.VPNModeSpecific {
		item.VPNItemID = id
	}
	return true
}
