package models

import (
	"database/sql"
	"time"

	"github.com/crewjam/saml"
	"github.com/gobuffalo/pop/v6"
	"github.com/gofrs/uuid"
	"github.com/pkg/errors"
	"github.com/supabase/auth/internal/storage"
)

const delosSAMLNameIDMaxLength = 1024

// DelosSAMLSession binds the SAML login that created a session to it, so that
// Single Logout can find the session an IdP's LogoutRequest names.
type DelosSAMLSession struct {
	ID              uuid.UUID  `db:"id"`
	SSOProviderID   uuid.UUID  `db:"sso_provider_id"`
	SessionID       *uuid.UUID `db:"session_id"`
	FlowStateID     *uuid.UUID `db:"flow_state_id"`
	NameID          string     `db:"name_id"`
	NameIDFormat    string     `db:"name_id_format"`
	NameQualifier   string     `db:"name_qualifier"`
	SPNameQualifier string     `db:"sp_name_qualifier"`
	SessionIndex    string     `db:"session_index"`
	CreatedAt       time.Time  `db:"created_at"`
}

func (DelosSAMLSession) TableName() string { return "delos_saml_sessions" }

// NewDelosSAMLSession returns nil when the assertion carries no usable NameID:
// a LogoutRequest must name the subject, so such a login can never be ended
// by the IdP and there is nothing to bind.
func NewDelosSAMLSession(ssoProviderID uuid.UUID, assertion *saml.Assertion) *DelosSAMLSession {
	if assertion == nil || assertion.Subject == nil || assertion.Subject.NameID == nil {
		return nil
	}
	nameID := assertion.Subject.NameID
	if nameID.Value == "" || len(nameID.Value) > delosSAMLNameIDMaxLength {
		return nil
	}
	binding := &DelosSAMLSession{
		ID:              uuid.Must(uuid.NewV4()),
		SSOProviderID:   ssoProviderID,
		NameID:          nameID.Value,
		NameIDFormat:    nameID.Format,
		NameQualifier:   nameID.NameQualifier,
		SPNameQualifier: nameID.SPNameQualifier,
	}
	for _, statement := range assertion.AuthnStatements {
		if statement.SessionIndex != "" {
			binding.SessionIndex = statement.SessionIndex
			break
		}
	}
	return binding
}

func CreateDelosSAMLSession(tx *storage.Connection, binding *DelosSAMLSession) error {
	table := (&pop.Model{Value: DelosSAMLSession{}}).TableName()
	return tx.RawQuery(
		"INSERT INTO "+table+" (id, sso_provider_id, session_id, flow_state_id, name_id, name_id_format, name_qualifier, sp_name_qualifier, session_index) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
		binding.ID, binding.SSOProviderID, binding.SessionID, binding.FlowStateID, binding.NameID, binding.NameIDFormat, binding.NameQualifier, binding.SPNameQualifier, binding.SessionIndex,
	).Exec()
}

// BindDelosSAMLSessionToSession moves a PKCE login's binding from its flow
// state to the session the code exchange issued. It must run before the flow
// state is destroyed, which would cascade the binding away.
func BindDelosSAMLSessionToSession(tx *storage.Connection, flowStateID, sessionID uuid.UUID) error {
	table := (&pop.Model{Value: DelosSAMLSession{}}).TableName()
	return tx.RawQuery("UPDATE "+table+" SET session_id = ?, flow_state_id = NULL WHERE flow_state_id = ?", sessionID, flowStateID).Exec()
}

// FindDelosSAMLSessionBySessionID returns nil without error when the session
// was not created by a SAML login (or predates this binding).
func FindDelosSAMLSessionBySessionID(tx *storage.Connection, sessionID uuid.UUID) (*DelosSAMLSession, error) {
	var binding DelosSAMLSession
	if err := tx.Q().Where("session_id = ?", sessionID).First(&binding); err != nil {
		if errors.Cause(err) == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return &binding, nil
}

// FindDelosSAMLSessionsForLogout returns the sessions a LogoutRequest names:
// every session of that subject at that IdP, narrowed to one IdP session when
// the request carries a SessionIndex.
func FindDelosSAMLSessionsForLogout(tx *storage.Connection, ssoProviderID uuid.UUID, nameID, sessionIndex string) ([]DelosSAMLSession, error) {
	var bindings []DelosSAMLSession
	query := tx.Q().Where("sso_provider_id = ? AND name_id = ? AND session_id IS NOT NULL", ssoProviderID, nameID)
	if sessionIndex != "" {
		query = query.Where("session_index = ?", sessionIndex)
	}
	if err := query.All(&bindings); err != nil {
		return nil, err
	}
	return bindings, nil
}
