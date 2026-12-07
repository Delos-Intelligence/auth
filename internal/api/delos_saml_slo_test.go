package api

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/gofrs/uuid"
	jwt "github.com/golang-jwt/jwt/v5"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/models"
)

const (
	sloTestIdPEntityID = "https://idp.example.com/metadata"
	sloTestIdPSLOURL   = "https://idp.example.com/slo"
	sloTestNameID      = "alice@example.com"
)

type SAMLSingleLogoutTestSuite struct {
	suite.Suite
	API    *API
	Config *conf.GlobalConfiguration

	// idp signs what the IdP sends; it is a ServiceProvider only because
	// that type carries the key, certificate and signing helpers.
	idp        *saml.ServiceProvider
	providerID uuid.UUID
	user       *models.User
}

func TestSAMLSingleLogout(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)
	defer api.db.Close()

	if config.SAML.Enabled {
		suite.Run(t, &SAMLSingleLogoutTestSuite{API: api, Config: config})
	}
}

func (ts *SAMLSingleLogoutTestSuite) SetupTest() {
	require.NoError(ts.T(), models.TruncateAll(ts.API.db))

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(ts.T(), err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "idp.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(ts.T(), err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(ts.T(), err)
	ts.idp = &saml.ServiceProvider{Key: key, Certificate: cert, SignatureMethod: dsig.RSASHA256SignatureMethod}

	adminJWT, err := jwt.NewWithClaims(jwt.SigningMethodHS256, &AccessTokenClaims{Role: "supabase_admin"}).SignedString([]byte(ts.Config.JWT.Secret))
	require.NoError(ts.T(), err)
	body, err := json.Marshal(map[string]any{"type": "saml", "metadata_xml": sloTestIdPMetadata(cert)})
	require.NoError(ts.T(), err)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/admin/sso/providers", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminJWT)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	require.Equal(ts.T(), http.StatusCreated, w.Code, w.Body.String())
	var created struct {
		ID uuid.UUID `json:"id"`
	}
	require.NoError(ts.T(), json.Unmarshal(w.Body.Bytes(), &created))
	ts.providerID = created.ID

	ts.user, err = models.NewUser("", sloTestNameID, "", ts.Config.JWT.Aud, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(ts.user))
}

func sloTestIdPMetadata(cert *x509.Certificate) string {
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%[1]s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%[2]s</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%[3]s"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%[3]s"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, sloTestIdPEntityID, base64.StdEncoding.EncodeToString(cert.Raw), sloTestIdPSLOURL)
}

// newSAMLSession creates a session as a SAML login at the test IdP would.
func (ts *SAMLSingleLogoutTestSuite) newSAMLSession(sessionIndex string) *models.Session {
	session, err := models.NewSession(ts.user.ID, nil)
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(session))
	require.NoError(ts.T(), models.CreateDelosSAMLSession(ts.API.db, &models.DelosSAMLSession{
		ID:            uuid.Must(uuid.NewV4()),
		SSOProviderID: ts.providerID,
		SessionID:     &session.ID,
		NameID:        sloTestNameID,
		NameIDFormat:  string(saml.EmailAddressNameIDFormat),
		SessionIndex:  sessionIndex,
	}))
	return session
}

func (ts *SAMLSingleLogoutTestSuite) sessionExists(id uuid.UUID) bool {
	_, err := models.FindSessionByID(ts.API.db, id, false)
	if models.IsNotFoundError(err) {
		return false
	}
	require.NoError(ts.T(), err)
	return true
}

func (ts *SAMLSingleLogoutTestSuite) sloURL() string {
	sp := ts.API.newSAMLServiceProvider(nil, false, ts.Config.SAML.RSAPrivateKey, ts.Config.SAML.Certificate)
	return sp.SloURL.String()
}

func (ts *SAMLSingleLogoutTestSuite) idpLogoutRequest(sessionIndex string) *saml.LogoutRequest {
	request := &saml.LogoutRequest{
		ID:           samlMessageID(),
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Destination:  ts.sloURL(),
		Issuer:       &saml.Issuer{Value: sloTestIdPEntityID},
		NameID:       &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: sloTestNameID},
	}
	if sessionIndex != "" {
		request.SessionIndex = &saml.SessionIndex{Value: sessionIndex}
	}
	return request
}

func (ts *SAMLSingleLogoutTestSuite) serve(req *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	return w
}

// readRedirectMessage verifies a Redirect-binding message signed by key and
// returns its XML and RelayState.
func readRedirectMessage(t *testing.T, location, parameter string, key *rsa.PublicKey) ([]byte, string) {
	u, err := url.Parse(location)
	require.NoError(t, err)
	raw, err := rawQueryParameters(u.RawQuery)
	require.NoError(t, err)

	octets := parameter + "=" + raw[parameter]
	if relayState, ok := raw["RelayState"]; ok {
		octets += "&RelayState=" + relayState
	}
	octets += "&SigAlg=" + raw["SigAlg"]
	require.Equal(t, dsig.RSASHA256SignatureMethod, u.Query().Get("SigAlg"))
	signature, err := base64.StdEncoding.DecodeString(u.Query().Get("Signature"))
	require.NoError(t, err)
	digest := sha256.Sum256([]byte(octets))
	require.NoError(t, rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature))

	deflated, err := base64.StdEncoding.DecodeString(u.Query().Get(parameter))
	require.NoError(t, err)
	message, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	require.NoError(t, err)
	return message, u.Query().Get("RelayState")
}

func (ts *SAMLSingleLogoutTestSuite) TestIdPRedirectLogoutRequestRevokesItsSession() {
	named := ts.newSAMLSession("idp-session-1")
	other := ts.newSAMLSession("idp-session-2")

	u, err := samlSignedRedirectURL(ts.idp, ts.sloURL(), "SAMLRequest", ts.idpLogoutRequest("idp-session-1").Element(), "relay")
	require.NoError(ts.T(), err)
	w := ts.serve(httptest.NewRequest(http.MethodGet, "http://localhost/sso/saml/slo?"+u.RawQuery, nil))

	require.Equal(ts.T(), http.StatusFound, w.Code, w.Body.String())
	require.False(ts.T(), ts.sessionExists(named.ID))
	require.True(ts.T(), ts.sessionExists(other.ID), "a SessionIndex narrows the logout to one IdP session")

	message, relayState := readRedirectMessage(ts.T(), w.Header().Get("Location"), "SAMLResponse", ts.Config.SAML.Certificate.PublicKey.(*rsa.PublicKey))
	require.Equal(ts.T(), "relay", relayState)
	var response saml.LogoutResponse
	require.NoError(ts.T(), xml.Unmarshal(message, &response))
	require.Equal(ts.T(), saml.StatusSuccess, response.Status.StatusCode.Value)
	require.Equal(ts.T(), sloTestIdPSLOURL, response.Destination)
}

func (ts *SAMLSingleLogoutTestSuite) TestIdPLogoutRequestWithoutSessionIndexRevokesEverySession() {
	first := ts.newSAMLSession("idp-session-1")
	second := ts.newSAMLSession("idp-session-2")

	u, err := samlSignedRedirectURL(ts.idp, ts.sloURL(), "SAMLRequest", ts.idpLogoutRequest("").Element(), "")
	require.NoError(ts.T(), err)
	w := ts.serve(httptest.NewRequest(http.MethodGet, "http://localhost/sso/saml/slo?"+u.RawQuery, nil))

	require.Equal(ts.T(), http.StatusFound, w.Code, w.Body.String())
	require.False(ts.T(), ts.sessionExists(first.ID))
	require.False(ts.T(), ts.sessionExists(second.ID))
}

func (ts *SAMLSingleLogoutTestSuite) TestIdPPostLogoutRequestRevokesItsSession() {
	session := ts.newSAMLSession("idp-session-1")

	request := ts.idpLogoutRequest("idp-session-1")
	require.NoError(ts.T(), ts.idp.SignLogoutRequest(request))
	doc := etree.NewDocument()
	doc.SetRoot(request.Element())
	signed, err := doc.WriteToBytes()
	require.NoError(ts.T(), err)

	form := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString(signed)}, "RelayState": {"relay"}}
	req := httptest.NewRequest(http.MethodPost, "http://localhost/sso/saml/slo", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := ts.serve(req)

	require.Equal(ts.T(), http.StatusOK, w.Code, w.Body.String())
	require.False(ts.T(), ts.sessionExists(session.ID))
	require.Contains(ts.T(), w.Body.String(), `action="`+sloTestIdPSLOURL+`"`)
	require.Contains(ts.T(), w.Body.String(), `name="SAMLResponse"`)
}

func (ts *SAMLSingleLogoutTestSuite) TestIdPLogoutRequestMustBeSignedByTheIdP() {
	session := ts.newSAMLSession("idp-session-1")
	element := ts.idpLogoutRequest("idp-session-1").Element()

	forgerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(ts.T(), err)
	forger := &saml.ServiceProvider{Key: forgerKey, Certificate: ts.idp.Certificate, SignatureMethod: dsig.RSASHA256SignatureMethod}
	forged, err := samlSignedRedirectURL(forger, ts.sloURL(), "SAMLRequest", element, "")
	require.NoError(ts.T(), err)

	signed, err := samlSignedRedirectURL(ts.idp, ts.sloURL(), "SAMLRequest", element, "")
	require.NoError(ts.T(), err)
	query := signed.Query()
	unsigned := "SAMLRequest=" + url.QueryEscape(query.Get("SAMLRequest"))
	tampered := strings.Replace(signed.RawQuery, "SAMLRequest=", "RelayState=x&SAMLRequest=", 1)

	for name, rawQuery := range map[string]string{"forged": forged.RawQuery, "unsigned": unsigned, "tampered": tampered} {
		w := ts.serve(httptest.NewRequest(http.MethodGet, "http://localhost/sso/saml/slo?"+rawQuery, nil))
		require.Equal(ts.T(), http.StatusBadRequest, w.Code, name)
	}
	require.True(ts.T(), ts.sessionExists(session.ID))
}

func (ts *SAMLSingleLogoutTestSuite) TestIdPLogoutRequestForAnotherDestinationIsRefused() {
	session := ts.newSAMLSession("idp-session-1")
	request := ts.idpLogoutRequest("idp-session-1")
	request.Destination = "https://other-sp.example.com/slo"

	u, err := samlSignedRedirectURL(ts.idp, ts.sloURL(), "SAMLRequest", request.Element(), "")
	require.NoError(ts.T(), err)
	w := ts.serve(httptest.NewRequest(http.MethodGet, "http://localhost/sso/saml/slo?"+u.RawQuery, nil))

	require.Equal(ts.T(), http.StatusBadRequest, w.Code)
	require.True(ts.T(), ts.sessionExists(session.ID))
}

func (ts *SAMLSingleLogoutTestSuite) TestPKCEExchangeMovesTheBindingToTheSession() {
	verifier := strings.Repeat("v", 50)
	flowState, err := models.NewFlowState(models.FlowStateParams{
		ProviderType:         "sso:" + ts.providerID.String(),
		AuthenticationMethod: models.SSOSAML,
		CodeChallenge:        verifier,
		CodeChallengeMethod:  "plain",
		UserID:               &ts.user.ID,
	})
	require.NoError(ts.T(), err)
	require.NoError(ts.T(), ts.API.db.Create(flowState))
	require.NoError(ts.T(), models.CreateDelosSAMLSession(ts.API.db, &models.DelosSAMLSession{
		ID:            uuid.Must(uuid.NewV4()),
		SSOProviderID: ts.providerID,
		FlowStateID:   &flowState.ID,
		NameID:        sloTestNameID,
		SessionIndex:  "idp-session-1",
	}))

	body, err := json.Marshal(map[string]string{"auth_code": *flowState.AuthCode, "code_verifier": verifier})
	require.NoError(ts.T(), err)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/token?grant_type=pkce", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := ts.serve(req)
	require.Equal(ts.T(), http.StatusOK, w.Code, w.Body.String())

	sessionID := uuid.FromStringOrNil(w.Header().Get("sb-auth-session-id"))
	binding, err := models.FindDelosSAMLSessionBySessionID(ts.API.db, sessionID)
	require.NoError(ts.T(), err)
	require.NotNil(ts.T(), binding, "the flow state is gone, the binding must survive on the session")
	require.Nil(ts.T(), binding.FlowStateID)
	require.Equal(ts.T(), "idp-session-1", binding.SessionIndex)
}

func TestNewDelosSAMLSession(t *testing.T) {
	providerID := uuid.Must(uuid.NewV4())
	assertion := &saml.Assertion{
		Subject: &saml.Subject{NameID: &saml.NameID{
			Format:          string(saml.PersistentNameIDFormat),
			NameQualifier:   "idp",
			SPNameQualifier: "sp",
			Value:           "subject",
		}},
		AuthnStatements: []saml.AuthnStatement{{SessionIndex: "index"}},
	}
	binding := models.NewDelosSAMLSession(providerID, assertion)
	require.NotNil(t, binding)
	require.Equal(t, providerID, binding.SSOProviderID)
	require.Equal(t, "subject", binding.NameID)
	require.Equal(t, "idp", binding.NameQualifier)
	require.Equal(t, "sp", binding.SPNameQualifier)
	require.Equal(t, "index", binding.SessionIndex)

	require.Nil(t, models.NewDelosSAMLSession(providerID, &saml.Assertion{Subject: &saml.Subject{}}),
		"no NameID: the IdP could never name this login in a LogoutRequest")
	assertion.Subject.NameID.Value = strings.Repeat("x", 1025)
	require.Nil(t, models.NewDelosSAMLSession(providerID, assertion))
}
