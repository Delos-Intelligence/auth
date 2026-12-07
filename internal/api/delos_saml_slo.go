package api

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/gofrs/uuid"
	xrv "github.com/mattermost/xml-roundtrip-validator"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/russellhaering/goxmldsig/etreeutils"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/observability"
	"github.com/supabase/auth/internal/storage"
)

const (
	samlLogoutMaxMessageBytes = 256 << 10
	samlLogoutSignatureAlg    = dsig.RSASHA256SignatureMethod
)

// SamlSlo is the Single Logout service the SP metadata advertises, over the
// HTTP-Redirect (GET) and HTTP-POST bindings. It handles IdP-initiated
// LogoutRequests by revoking the matching sessions and returning a signed
// LogoutResponse to the IdP.
func (a *API) SamlSlo(w http.ResponseWriter, r *http.Request) error {
	message, err := readSAMLLogoutRequest(r)
	if err != nil {
		return err
	}
	return a.samlSloRequest(w, r, message)
}

func (a *API) samlSloRequest(w http.ResponseWriter, r *http.Request, message *samlLogoutMessage) error {
	ctx := r.Context()
	db := a.db.WithContext(ctx)
	config := a.config
	log := observability.GetLogEntry(r).Entry

	var peek saml.LogoutRequest
	if err := xml.Unmarshal(message.xml, &peek); err != nil { // #nosec G709 -- only the Issuer is read before the signature is verified
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "SAMLRequest is not a valid LogoutRequest").WithInternalError(err)
	}
	if peek.Issuer == nil || peek.Issuer.Value == "" {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "LogoutRequest has no Issuer")
	}

	ssoProvider, err := models.FindSAMLProviderByEntityID(db, peek.Issuer.Value)
	if models.IsNotFoundError(err) {
		return apierrors.NewNotFoundError(apierrors.ErrorCodeSAMLIdPNotFound, "A SAML connection has not been established with this Identity Provider")
	} else if err != nil {
		return err
	}
	if !ssoProvider.IsEnabled() {
		return apierrors.NewNotFoundError(apierrors.ErrorCodeSSOProviderDisabled, "SSO Provider assigned for this domain is currently disabled")
	}
	idpMetadata, err := ssoProvider.SAMLProvider.EntityDescriptor()
	if err != nil {
		return err
	}

	verifiedXML, err := verifySAMLLogoutSignature(message, idpMetadata)
	if err != nil {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "LogoutRequest signature is not valid").WithInternalError(err)
	}
	var request saml.LogoutRequest
	if err := xml.Unmarshal(verifiedXML, &request); err != nil { // #nosec G709 -- signature verified above
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "SAMLRequest is not a valid LogoutRequest").WithInternalError(err)
	}

	sp := a.samlLogoutServiceProvider(idpMetadata)
	if err := validateSAMLLogoutRequest(&request, ssoProvider.SAMLProvider.EntityID, sp.SloURL.String(), time.Now()); err != nil {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "LogoutRequest is not valid: %s", err.Error())
	}

	sessionIndex := ""
	if request.SessionIndex != nil {
		sessionIndex = request.SessionIndex.Value
	}

	revoked := 0
	err = db.Transaction(func(tx *storage.Connection) error {
		bindings, terr := models.FindDelosSAMLSessionsForLogout(tx, ssoProvider.ID, request.NameID.Value, sessionIndex)
		if terr != nil {
			return terr
		}
		for _, binding := range bindings {
			session, terr := models.FindSessionByID(tx, *binding.SessionID, false)
			if models.IsNotFoundError(terr) {
				continue
			} else if terr != nil {
				return terr
			}
			user, terr := models.FindUserByID(tx, session.UserID)
			if terr != nil {
				return terr
			}
			if terr := models.NewAuditLogEntry(config.AuditLog, r, tx, user, models.LogoutAction, "", map[string]interface{}{
				"provider":     "saml",
				"initiated_by": "idp",
			}); terr != nil {
				return terr
			}
			if terr := models.LogoutSession(tx, session.ID); terr != nil {
				return terr
			}
			revoked++
		}
		return nil
	})
	if err != nil {
		return apierrors.NewInternalServerError("Error logging out SAML sessions").WithInternalError(err)
	}
	log.WithField("sso_provider_id", ssoProvider.ID.String()).
		WithField("revoked_sessions", revoked).
		Info("SAML LogoutRequest processed")

	response := saml.LogoutResponse{
		ID:           samlMessageID(),
		InResponseTo: request.ID,
		Version:      "2.0",
		IssueInstant: time.Now().UTC(),
		Issuer:       samlServiceProviderIssuer(sp),
		Status:       saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
	}

	// Answer over the binding the request came in on, else the other one.
	bindings := []string{saml.HTTPRedirectBinding, saml.HTTPPostBinding}
	if message.binding == saml.HTTPPostBinding {
		bindings = []string{saml.HTTPPostBinding, saml.HTTPRedirectBinding}
	}
	for _, binding := range bindings {
		location, responseLocation := samlIdPLogoutEndpoint(idpMetadata, binding)
		if responseLocation == "" {
			responseLocation = location
		}
		if responseLocation == "" {
			continue
		}
		response.Destination = responseLocation

		if binding == saml.HTTPRedirectBinding {
			u, err := samlSignedRedirectURL(sp, responseLocation, "SAMLResponse", response.Element(), message.relayState)
			if err != nil {
				return apierrors.NewInternalServerError("Unable to sign LogoutResponse").WithInternalError(err)
			}
			http.Redirect(w, r, u.String(), http.StatusFound) // #nosec G710 -- destination comes from the IdP's metadata
			return nil
		}

		if err := sp.SignLogoutResponse(&response); err != nil {
			return apierrors.NewInternalServerError("Unable to sign LogoutResponse").WithInternalError(err)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, err := w.Write(response.Post(message.relayState)) // #nosec G705 -- html/template escapes every value
		return err
	}

	http.Redirect(w, r, config.SiteURL, http.StatusSeeOther)
	return nil
}

func validateSAMLLogoutRequest(request *saml.LogoutRequest, idpEntityID, sloURL string, now time.Time) error {
	if request.Issuer == nil || request.Issuer.Value != idpEntityID {
		return errors.New("issuer does not match the signing Identity Provider")
	}
	if request.Destination != "" && request.Destination != sloURL {
		return fmt.Errorf("destination does not match %q", sloURL)
	}
	if request.IssueInstant.After(now.Add(saml.MaxClockSkew)) {
		return errors.New("issued in the future")
	}
	if request.IssueInstant.Add(saml.MaxIssueDelay + saml.MaxClockSkew).Before(now) {
		return errors.New("expired")
	}
	if request.NotOnOrAfter != nil && !now.Before(request.NotOnOrAfter.Add(saml.MaxClockSkew)) {
		return errors.New("expired")
	}
	if request.NameID == nil || request.NameID.Value == "" {
		return errors.New("no NameID")
	}
	return nil
}

type samlLogoutMessage struct {
	binding    string
	xml        []byte
	relayState string

	// HTTP-Redirect binding only: the signature covers the query octets as
	// sent, not the XML.
	signedOctets string
	sigAlg       string
	signature    []byte
}

func readSAMLLogoutRequest(r *http.Request) (*samlLogoutMessage, error) {
	invalid := func(format string, args ...any) error {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, format, args...)
	}

	if r.Method == http.MethodGet {
		raw, err := rawQueryParameters(r.URL.RawQuery)
		if err != nil {
			return nil, invalid("%s", err.Error())
		}
		encoded, ok := raw["SAMLRequest"]
		if !ok {
			return nil, invalid("SAMLRequest is missing")
		}
		value, err := url.QueryUnescape(encoded)
		if err != nil {
			return nil, invalid("SAMLRequest is not URL-encoded")
		}
		deflated, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			return nil, invalid("SAMLRequest is not a valid Base64 string")
		}
		message := &samlLogoutMessage{binding: saml.HTTPRedirectBinding}
		message.xml, err = io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(deflated)), samlLogoutMaxMessageBytes+1))
		if err != nil {
			return nil, invalid("SAMLRequest is not DEFLATE-encoded")
		}

		octets := "SAMLRequest=" + encoded
		if relayState, ok := raw["RelayState"]; ok {
			octets += "&RelayState=" + relayState
			if message.relayState, err = url.QueryUnescape(relayState); err != nil {
				return nil, invalid("RelayState is not URL-encoded")
			}
		}
		if signature, ok := raw["Signature"]; ok {
			sigAlg := raw["SigAlg"]
			message.signedOctets = octets + "&SigAlg=" + sigAlg
			if message.sigAlg, err = url.QueryUnescape(sigAlg); err != nil {
				return nil, invalid("SigAlg is not URL-encoded")
			}
			unescaped, err := url.QueryUnescape(signature)
			if err != nil {
				return nil, invalid("Signature is not URL-encoded")
			}
			if message.signature, err = base64.StdEncoding.DecodeString(unescaped); err != nil {
				return nil, invalid("Signature is not a valid Base64 string")
			}
		}
		return message, checkSAMLLogoutXML(message)
	}

	if err := r.ParseForm(); err != nil {
		return nil, invalid("Unable to parse the form")
	}
	value := r.PostForm.Get("SAMLRequest")
	if value == "" {
		return nil, invalid("SAMLRequest is missing")
	}
	message := &samlLogoutMessage{binding: saml.HTTPPostBinding}
	var err error
	if message.xml, err = base64.StdEncoding.DecodeString(value); err != nil {
		return nil, invalid("SAMLRequest is not a valid Base64 string")
	}
	message.relayState = r.PostForm.Get("RelayState")
	return message, checkSAMLLogoutXML(message)
}

func checkSAMLLogoutXML(message *samlLogoutMessage) error {
	if len(message.xml) > samlLogoutMaxMessageBytes {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "SAMLRequest is too large")
	}
	if err := xrv.Validate(bytes.NewReader(message.xml)); err != nil {
		return apierrors.NewBadRequestError(apierrors.ErrorCodeValidationFailed, "SAMLRequest is not valid XML").WithInternalError(err)
	}
	return nil
}

// rawQueryParameters keeps the values exactly as sent: the Redirect binding
// signs those octets, and re-encoding them would not reproduce the IdP's.
func rawQueryParameters(rawQuery string) (map[string]string, error) {
	parameters := map[string]string{}
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		key, value, _ := strings.Cut(pair, "=")
		if _, seen := parameters[key]; seen {
			return nil, fmt.Errorf("query parameter %q is repeated", key)
		}
		parameters[key] = value
	}
	return parameters, nil
}

// verifySAMLLogoutSignature returns the XML the signature covers. An unsigned
// message is refused: over the front-channel bindings, the signature is the
// only proof the IdP sent it.
func verifySAMLLogoutSignature(message *samlLogoutMessage, idpMetadata *saml.EntityDescriptor) ([]byte, error) {
	certs, err := samlIdPSigningCertificates(idpMetadata)
	if err != nil {
		return nil, err
	}

	if message.binding == saml.HTTPRedirectBinding {
		if message.signature == nil {
			return nil, errors.New("message is not signed")
		}
		var hash crypto.Hash
		switch message.sigAlg {
		case dsig.RSASHA1SignatureMethod:
			hash = crypto.SHA1
		case dsig.RSASHA256SignatureMethod:
			hash = crypto.SHA256
		case dsig.RSASHA512SignatureMethod:
			hash = crypto.SHA512
		default:
			return nil, fmt.Errorf("unsupported SigAlg %q", message.sigAlg)
		}
		hasher := hash.New()
		hasher.Write([]byte(message.signedOctets))
		digest := hasher.Sum(nil)
		for _, cert := range certs {
			if key, ok := cert.PublicKey.(*rsa.PublicKey); ok && rsa.VerifyPKCS1v15(key, hash, digest, message.signature) == nil {
				return message.xml, nil
			}
		}
		return nil, errors.New("signature does not match any IdP signing certificate")
	}

	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(message.xml); err != nil {
		return nil, err
	}
	root := doc.Root()
	if root == nil {
		return nil, errors.New("empty message")
	}
	signature := root.FindElement("./Signature")
	if signature == nil {
		return nil, errors.New("message is not signed")
	}
	// A KeyInfo without a certificate (e.g. RSAKeyValue) names a key the
	// metadata does not vouch for; drop it so the metadata certificates decide.
	if root.FindElement("./Signature/KeyInfo/X509Data/X509Certificate") == nil {
		if keyInfo := signature.FindElement("KeyInfo"); keyInfo != nil {
			signature.RemoveChild(keyInfo)
		}
	}

	nsContext, err := etreeutils.NSBuildParentContext(root)
	if err != nil {
		return nil, err
	}
	if nsContext, err = nsContext.SubContext(root); err != nil {
		return nil, err
	}
	detached, err := etreeutils.NSDetatch(nsContext, root)
	if err != nil {
		return nil, err
	}

	validation := dsig.NewDefaultValidationContext(&dsig.MemoryX509CertificateStore{Roots: certs})
	validation.IdAttribute = "ID"
	verified, err := validation.Validate(detached)
	if err != nil {
		return nil, err
	}
	out := etree.NewDocument()
	out.SetRoot(verified)
	return out.WriteToBytes()
}

func samlIdPSigningCertificates(idpMetadata *saml.EntityDescriptor) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, descriptor := range idpMetadata.IDPSSODescriptors {
		for _, key := range descriptor.KeyDescriptors {
			if key.Use != "" && key.Use != "signing" {
				continue
			}
			for _, certificate := range key.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(certificate.Data), ""))
				if err != nil {
					return nil, err
				}
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					return nil, err
				}
				certs = append(certs, cert)
			}
		}
	}
	if len(certs) == 0 {
		return nil, errors.New("IdP metadata has no signing certificate")
	}
	return certs, nil
}

func samlIdPLogoutEndpoint(idpMetadata *saml.EntityDescriptor, binding string) (location, responseLocation string) {
	for _, descriptor := range idpMetadata.IDPSSODescriptors {
		for _, service := range descriptor.SingleLogoutServices {
			if service.Binding == binding {
				return service.Location, service.ResponseLocation
			}
		}
	}
	return "", ""
}

func (a *API) samlLogoutServiceProvider(idpMetadata *saml.EntityDescriptor) *saml.ServiceProvider {
	sp := a.newSAMLServiceProvider(idpMetadata, false, a.config.SAML.RSAPrivateKey, a.config.SAML.Certificate)
	sp.SignatureMethod = samlLogoutSignatureAlg
	return sp
}

func samlServiceProviderIssuer(sp *saml.ServiceProvider) *saml.Issuer {
	entityID := sp.EntityID
	if entityID == "" {
		entityID = sp.MetadataURL.String()
	}
	return &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: entityID}
}

// samlSignedRedirectURL encodes a message for the HTTP-Redirect binding, which
// signs the query string rather than the XML.
func samlSignedRedirectURL(sp *saml.ServiceProvider, destination, parameter string, message *etree.Element, relayState string) (*url.URL, error) {
	doc := etree.NewDocument()
	doc.SetRoot(message)
	var deflated bytes.Buffer
	writer, err := flate.NewWriter(&deflated, flate.BestCompression)
	if err != nil {
		return nil, err
	}
	if _, err := doc.WriteTo(writer); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}

	query := parameter + "=" + url.QueryEscape(base64.StdEncoding.EncodeToString(deflated.Bytes()))
	if relayState != "" {
		query += "&RelayState=" + url.QueryEscape(relayState)
	}
	query += "&SigAlg=" + url.QueryEscape(sp.SignatureMethod)
	signing, err := saml.GetSigningContext(sp)
	if err != nil {
		return nil, err
	}
	signature, err := signing.SignString(query)
	if err != nil {
		return nil, err
	}
	query += "&Signature=" + url.QueryEscape(base64.StdEncoding.EncodeToString(signature))

	u, err := url.Parse(destination)
	if err != nil {
		return nil, err
	}
	if u.RawQuery != "" {
		u.RawQuery += "&" + query
	} else {
		u.RawQuery = query
	}
	return u, nil
}

func samlMessageID() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return fmt.Sprintf("id-%x", b)
}

// issuedSessionID reads back the session IssueRefreshToken just created, from
// the header it reports it in.
func issuedSessionID(headers http.Header) (uuid.UUID, error) {
	id, err := uuid.FromString(headers.Get("sb-auth-session-id"))
	if err != nil {
		return uuid.Nil, apierrors.NewInternalServerError("Issued session has no id").WithInternalError(err)
	}
	return id, nil
}
