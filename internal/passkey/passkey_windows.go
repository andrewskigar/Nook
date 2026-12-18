//go:build windows

package passkey

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/andrewskigar/nook/internal/app"
	"github.com/andrewskigar/nook/internal/domain/secret"
	"github.com/andrewskigar/nook/internal/domain/vault"
)

const (
	minWebAuthnPRFAPIVersion = 6
	maxPasskeyPRFOutputBytes = 128

	webAuthnRPEntityVersion             = 1
	webAuthnUserEntityVersion           = 1
	webAuthnClientDataVersion           = 1
	webAuthnCOSECredentialParamVersion  = 1
	webAuthnCredentialExVersion         = 1
	webAuthnMakeCredOptionsVersion6     = 6
	webAuthnMakeCredOptionsVersion8     = 8
	webAuthnGetAssertionOptionsVersion6 = 6

	webAuthnUserVerificationRequired   = 1
	webAuthnAttestationConveyanceNone  = 1
	webAuthnAuthenticatorAttachmentAny = 0
	webAuthnDefaultTimeoutMilliseconds = 60000

	coseAlgES256 = -7
	coseAlgEdDSA = -8
	coseAlgRS256 = -257
)

var (
	webauthnDLL                   = windows.NewLazySystemDLL("webauthn.dll")
	procGetAPIVersionNumber       = webauthnDLL.NewProc("WebAuthNGetApiVersionNumber")
	procGetCancellationID         = webauthnDLL.NewProc("WebAuthNGetCancellationId")
	procCancelCurrentOperation    = webauthnDLL.NewProc("WebAuthNCancelCurrentOperation")
	procMakeCredential            = webauthnDLL.NewProc("WebAuthNAuthenticatorMakeCredential")
	procGetAssertion              = webauthnDLL.NewProc("WebAuthNAuthenticatorGetAssertion")
	procFreeCredentialAttestation = webauthnDLL.NewProc("WebAuthNFreeCredentialAttestation")
	procFreeAssertion             = webauthnDLL.NewProc("WebAuthNFreeAssertion")

	user32DLL               = windows.NewLazySystemDLL("user32.dll")
	kernel32DLL             = windows.NewLazySystemDLL("kernel32.dll")
	procGetForegroundWindow = user32DLL.NewProc("GetForegroundWindow")
	procGetDesktopWindow    = user32DLL.NewProc("GetDesktopWindow")
	procGetConsoleWindow    = kernel32DLL.NewProc("GetConsoleWindow")
)

// Exact Win32 ABI structures matching Microsoft's official <webauthn.h> (API versions 1..8).

type webAuthnRPEntityInformation struct {
	dwVersion uint32
	pwszID    *uint16
	pwszName  *uint16
	pwszIcon  *uint16
}

type webAuthnUserEntityInformation struct {
	dwVersion       uint32
	cbID            uint32
	pbID            *byte
	pwszName        *uint16
	pwszIcon        *uint16
	pwszDisplayName *uint16
}

type webAuthnClientData struct {
	dwVersion        uint32
	cbClientDataJSON uint32
	pbClientDataJSON *byte
	pwszHashAlgID    *uint16
}

type webAuthnCOSECredentialParameter struct {
	dwVersion          uint32
	pwszCredentialType *uint16
	lAlg               int32
}

type webAuthnCOSECredentialParameters struct {
	cCredentialParameters uint32
	pCredentialParameters *webAuthnCOSECredentialParameter
}

type webAuthnCredential struct {
	dwVersion          uint32
	cbID               uint32
	pbID               *byte
	pwszCredentialType *uint16
}

type webAuthnCredentials struct {
	cCredentials uint32
	pCredentials *webAuthnCredential
}

type webAuthnCredentialEx struct {
	dwVersion          uint32
	cbID               uint32
	pbID               *byte
	pwszCredentialType *uint16
	_                  uint32 // dwTransports (0 = any transport)
}

type webAuthnCredentialList struct {
	cCredentials  uint32
	ppCredentials **webAuthnCredentialEx
}

type webAuthnExtension struct {
	pwszExtensionIdentifier *uint16
	cbExtension             uint32
	pvExtension             unsafe.Pointer
}

type webAuthnExtensions struct {
	cExtensions uint32
	pExtensions *webAuthnExtension
}

type webAuthnHMACSecretSalt struct {
	cbFirst uint32
	pbFirst *byte
	_       uint32 // cbSecond
	_       *byte  // pbSecond
}

type webAuthnHMACSecretSaltValues struct {
	pGlobalHmacSalt *webAuthnHMACSecretSalt
	_               uint32  // cCredWithHmacSecretSaltList
	_               uintptr // pCredWithHmacSecretSaltList
}

type webAuthnMakeCredentialOptions struct {
	dwVersion                         uint32
	dwTimeoutMilliseconds             uint32
	credentialList                    webAuthnCredentials
	extensions                        webAuthnExtensions
	dwAuthenticatorAttachment         uint32
	bRequireResidentKey               int32
	dwUserVerificationRequirement     uint32
	dwAttestationConveyancePreference uint32
	dwFlags                           uint32
	pCancellationID                   *byte
	pExcludeCredentialList            *webAuthnCredentialList
	dwEnterpriseAttestation           uint32
	dwLargeBlobSupport                uint32
	bPreferResidentKey                int32
	bBrowserInPrivateMode             int32
	bEnablePrf                        int32
	pLinkedDevice                     unsafe.Pointer
	cbJsonExt                         uint32
	pbJsonExt                         *byte
	pPRFGlobalEval                    *webAuthnHMACSecretSalt
	cCredentialHints                  uint32
	ppwszCredentialHints              **uint16
	bThirdPartyPayment                int32
}

type webAuthnGetAssertionOptions struct {
	dwVersion                     uint32
	dwTimeoutMilliseconds         uint32
	credentialList                webAuthnCredentials
	extensions                    webAuthnExtensions
	dwAuthenticatorAttachment     uint32
	dwUserVerificationRequirement uint32
	dwFlags                       uint32
	pwszU2fAppID                  *uint16
	pbU2fAppID                    *int32
	pCancellationID               *byte
	pAllowCredentialList          *webAuthnCredentialList
	dwCredLargeBlobOperation      uint32
	cbCredLargeBlob               uint32
	pbCredLargeBlob               *byte
	pHmacSecretSaltValues         *webAuthnHMACSecretSaltValues
	bBrowserInPrivateMode         int32
}

type webAuthnCredentialAttestation struct {
	dwVersion                  uint32
	pwszFormatType             *uint16
	cbAuthenticatorData        uint32
	pbAuthenticatorData        *byte
	cbAttestation              uint32
	pbAttestation              *byte
	dwAttestationDecodeType    uint32
	pvAttestationDecode        unsafe.Pointer
	cbAttestationObject        uint32
	pbAttestationObject        *byte
	cbCredentialID             uint32
	pbCredentialID             *byte
	extensions                 webAuthnExtensions
	dwUsedTransport            uint32
	bEpAtt                     int32
	bLargeBlobSupported        int32
	bResidentKey               int32
	bPrfEnabled                int32
	cbUnsignedExtensionOutputs uint32
	pbUnsignedExtensionOutputs *byte
	pHmacSecret                *webAuthnHMACSecretSalt
	bThirdPartyPayment         int32
}

type webAuthnAssertion struct {
	dwVersion                  uint32
	cbAuthenticatorData        uint32
	pbAuthenticatorData        *byte
	cbSignature                uint32
	pbSignature                *byte
	credential                 webAuthnCredential
	cbUserID                   uint32
	pbUserID                   *byte
	extensions                 webAuthnExtensions
	cbCredLargeBlob            uint32
	pbCredLargeBlob            *byte
	dwCredLargeBlobStatus      uint32
	pHmacSecret                *webAuthnHMACSecretSalt
	dwUsedTransport            uint32
	cbUnsignedExtensionOutputs uint32
	pbUnsignedExtensionOutputs *byte
}

func apiVersionOS() uint32 {
	if err := webauthnDLL.Load(); err != nil {
		return 0
	}
	if err := procGetAPIVersionNumber.Find(); err != nil {
		return 0
	}
	r1, _, _ := procGetAPIVersionNumber.Call()
	return uint32(r1)
}

func enrollOS(ctx context.Context, req app.PasskeyRegistration) (app.PasskeyEnrollment, error) {
	apiVer := apiVersionOS()
	if apiVer < minWebAuthnPRFAPIVersion {
		return app.PasskeyEnrollment{}, fmt.Errorf("%w: Windows webauthn.dll API v%d (requires >= v6)", ErrPRFNotSupported, apiVer)
	}
	rpID := strings.TrimSpace(req.RPID)
	if rpID == "" || len(rpID) > vault.MaxPasskeyRPIDLength || len(req.Salt) != vault.PasskeySaltLength {
		return app.PasskeyEnrollment{}, vault.ErrInvalidPasskeyParams
	}
	if len(req.UserID) == 0 {
		return app.PasskeyEnrollment{}, errors.New("passkey user ID is required")
	}

	rpIDUTF16, err := syscall.UTF16PtrFromString(rpID)
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}
	rpNameUTF16, err := syscall.UTF16PtrFromString("Nook Password Manager")
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}
	userNameUTF16, err := syscall.UTF16PtrFromString(req.UserName)
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}
	displayUTF16, err := syscall.UTF16PtrFromString(req.DisplayName)
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}
	credTypeUTF16, _ := syscall.UTF16PtrFromString("public-key")
	hashAlgUTF16, _ := syscall.UTF16PtrFromString("SHA-256")
	hmacIdentUTF16, _ := syscall.UTF16PtrFromString("hmac-secret")

	clientJSON, err := buildClientDataJSON("webauthn.create", rpID)
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}

	rpInfo := webAuthnRPEntityInformation{
		dwVersion: webAuthnRPEntityVersion,
		pwszID:    rpIDUTF16,
		pwszName:  rpNameUTF16,
	}
	userInfo := webAuthnUserEntityInformation{
		dwVersion:       webAuthnUserEntityVersion,
		cbID:            uint32(len(req.UserID)),
		pbID:            &req.UserID[0],
		pwszName:        userNameUTF16,
		pwszDisplayName: displayUTF16,
	}
	clientData := webAuthnClientData{
		dwVersion:        webAuthnClientDataVersion,
		cbClientDataJSON: uint32(len(clientJSON)),
		pbClientDataJSON: &clientJSON[0],
		pwszHashAlgID:    hashAlgUTF16,
	}

	coseParamsSlice := []webAuthnCOSECredentialParameter{
		{dwVersion: webAuthnCOSECredentialParamVersion, pwszCredentialType: credTypeUTF16, lAlg: coseAlgES256},
		{dwVersion: webAuthnCOSECredentialParamVersion, pwszCredentialType: credTypeUTF16, lAlg: coseAlgEdDSA},
		{dwVersion: webAuthnCOSECredentialParamVersion, pwszCredentialType: credTypeUTF16, lAlg: coseAlgRS256},
	}
	coseParams := webAuthnCOSECredentialParameters{
		cCredentialParameters: uint32(len(coseParamsSlice)),
		pCredentialParameters: &coseParamsSlice[0],
	}

	var hmacTrue int32 = 1
	ext := webAuthnExtension{
		pwszExtensionIdentifier: hmacIdentUTF16,
		cbExtension:             uint32(unsafe.Sizeof(hmacTrue)),
		pvExtension:             unsafe.Pointer(&hmacTrue),
	}

	saltStruct := webAuthnHMACSecretSalt{
		cbFirst: uint32(len(req.Salt)),
		pbFirst: &req.Salt[0],
	}

	optsVersion := uint32(webAuthnMakeCredOptionsVersion6)
	if apiVer >= webAuthnMakeCredOptionsVersion8 {
		optsVersion = webAuthnMakeCredOptionsVersion8
	}
	cancelID, stopCancel := startWebAuthnCancellation(ctx)
	defer stopCancel()

	opts := webAuthnMakeCredentialOptions{
		dwVersion:                         optsVersion,
		dwTimeoutMilliseconds:             webAuthnDefaultTimeoutMilliseconds,
		extensions:                        webAuthnExtensions{cExtensions: 1, pExtensions: &ext},
		dwAuthenticatorAttachment:         webAuthnAuthenticatorAttachmentAny,
		bPreferResidentKey:                1,
		dwUserVerificationRequirement:     webAuthnUserVerificationRequired,
		dwAttestationConveyancePreference: webAuthnAttestationConveyanceNone,
		bEnablePrf:                        1,
	}
	if cancelID != nil {
		opts.pCancellationID = (*byte)(unsafe.Pointer(cancelID))
	}
	if optsVersion >= webAuthnMakeCredOptionsVersion8 {
		opts.pPRFGlobalEval = &saltStruct
	}

	var attestation *webAuthnCredentialAttestation
	hr, _, _ := procMakeCredential.Call(
		resolveOwnerHWND(),
		uintptr(unsafe.Pointer(&rpInfo)),
		uintptr(unsafe.Pointer(&userInfo)),
		uintptr(unsafe.Pointer(&coseParams)),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&attestation)),
	)
	runtime.KeepAlive(rpInfo)
	runtime.KeepAlive(userInfo)
	runtime.KeepAlive(coseParams)
	runtime.KeepAlive(clientData)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(req)
	runtime.KeepAlive(clientJSON)
	runtime.KeepAlive(coseParamsSlice)
	runtime.KeepAlive(ext)
	runtime.KeepAlive(hmacTrue)
	runtime.KeepAlive(saltStruct)
	runtime.KeepAlive(rpIDUTF16)
	runtime.KeepAlive(rpNameUTF16)
	runtime.KeepAlive(userNameUTF16)
	runtime.KeepAlive(displayUTF16)
	runtime.KeepAlive(credTypeUTF16)
	runtime.KeepAlive(hashAlgUTF16)
	runtime.KeepAlive(hmacIdentUTF16)
	runtime.KeepAlive(cancelID)

	if int32(hr) < 0 {
		return app.PasskeyEnrollment{}, formatWebAuthnError(ctx, "WebAuthNAuthenticatorMakeCredential", hr)
	}
	if attestation == nil {
		return app.PasskeyEnrollment{}, errors.New("WebAuthNAuthenticatorMakeCredential returned nil attestation")
	}
	defer func() {
		_, _, _ = procFreeCredentialAttestation.Call(uintptr(unsafe.Pointer(attestation)))
	}()

	if attestation.cbCredentialID == 0 || attestation.pbCredentialID == nil || attestation.cbCredentialID > vault.MaxPasskeyCredentialIDLength {
		return app.PasskeyEnrollment{}, fmt.Errorf("%w: invalid authenticator credential ID length %d", vault.ErrInvalidPasskeyParams, attestation.cbCredentialID)
	}
	credID := make([]byte, attestation.cbCredentialID)
	copy(credID, unsafe.Slice(attestation.pbCredentialID, attestation.cbCredentialID))

	if attestation.dwVersion >= 5 && attestation.bPrfEnabled == 0 {
		return app.PasskeyEnrollment{}, ErrPRFNotSupported
	}

	// API v8+ may already return the evaluated PRF secret directly on attestation.pHmacSecret!
	if attestation.dwVersion >= 7 && attestation.pHmacSecret != nil && attestation.pHmacSecret.pbFirst != nil {
		if attestation.pHmacSecret.cbFirst > maxPasskeyPRFOutputBytes {
			return app.PasskeyEnrollment{}, fmt.Errorf("%w: authenticator PRF output length %d exceeds limit", ErrPRFNotSupported, attestation.pHmacSecret.cbFirst)
		}
		if attestation.pHmacSecret.cbFirst >= vault.PasskeySaltLength {
			prfBuf := make([]byte, attestation.pHmacSecret.cbFirst)
			copy(prfBuf, unsafe.Slice(attestation.pHmacSecret.pbFirst, attestation.pHmacSecret.cbFirst))
			return app.PasskeyEnrollment{
				CredentialID: credID,
				PRFSecret:    secret.TakeBytes(prfBuf),
			}, nil
		}
	}

	// Otherwise evaluate the initial salt via GetAssertion.
	prfSecret, err := assertPRFOS(ctx, app.PasskeyAssertion{
		RPID:         rpID,
		CredentialID: credID,
		Salt:         req.Salt,
	})
	if err != nil {
		return app.PasskeyEnrollment{}, err
	}
	return app.PasskeyEnrollment{
		CredentialID: credID,
		PRFSecret:    prfSecret,
	}, nil
}

func assertPRFOS(ctx context.Context, req app.PasskeyAssertion) (*secret.Bytes, error) {
	apiVer := apiVersionOS()
	if apiVer < minWebAuthnPRFAPIVersion {
		return nil, fmt.Errorf("%w: Windows webauthn.dll API v%d (requires >= v6)", ErrPRFNotSupported, apiVer)
	}
	rpID := strings.TrimSpace(req.RPID)
	if rpID == "" || len(rpID) > vault.MaxPasskeyRPIDLength ||
		len(req.CredentialID) == 0 || len(req.CredentialID) > vault.MaxPasskeyCredentialIDLength ||
		len(req.Salt) != vault.PasskeySaltLength {
		return nil, vault.ErrInvalidPasskeyParams
	}

	rpIDUTF16, err := syscall.UTF16PtrFromString(rpID)
	if err != nil {
		return nil, err
	}
	credTypeUTF16, _ := syscall.UTF16PtrFromString("public-key")
	hashAlgUTF16, _ := syscall.UTF16PtrFromString("SHA-256")

	clientJSON, err := buildClientDataJSON("webauthn.get", rpID)
	if err != nil {
		return nil, err
	}
	clientData := webAuthnClientData{
		dwVersion:        webAuthnClientDataVersion,
		cbClientDataJSON: uint32(len(clientJSON)),
		pbClientDataJSON: &clientJSON[0],
		pwszHashAlgID:    hashAlgUTF16,
	}

	credEx := webAuthnCredentialEx{
		dwVersion:          webAuthnCredentialExVersion,
		cbID:               uint32(len(req.CredentialID)),
		pbID:               &req.CredentialID[0],
		pwszCredentialType: credTypeUTF16,
	}
	credExPtr := &credEx
	allowList := webAuthnCredentialList{
		cCredentials:  1,
		ppCredentials: &credExPtr,
	}

	saltStruct := webAuthnHMACSecretSalt{
		cbFirst: uint32(len(req.Salt)),
		pbFirst: &req.Salt[0],
	}
	saltValues := webAuthnHMACSecretSaltValues{
		pGlobalHmacSalt: &saltStruct,
	}

	cancelID, stopCancel := startWebAuthnCancellation(ctx)
	defer stopCancel()

	opts := webAuthnGetAssertionOptions{
		dwVersion:                     webAuthnGetAssertionOptionsVersion6,
		dwTimeoutMilliseconds:         webAuthnDefaultTimeoutMilliseconds,
		dwAuthenticatorAttachment:     webAuthnAuthenticatorAttachmentAny,
		dwUserVerificationRequirement: webAuthnUserVerificationRequired,
		pAllowCredentialList:          &allowList,
		pHmacSecretSaltValues:         &saltValues,
	}
	if cancelID != nil {
		opts.pCancellationID = (*byte)(unsafe.Pointer(cancelID))
	}

	var assertion *webAuthnAssertion
	hr, _, _ := procGetAssertion.Call(
		resolveOwnerHWND(),
		uintptr(unsafe.Pointer(rpIDUTF16)),
		uintptr(unsafe.Pointer(&clientData)),
		uintptr(unsafe.Pointer(&opts)),
		uintptr(unsafe.Pointer(&assertion)),
	)
	runtime.KeepAlive(clientData)
	runtime.KeepAlive(opts)
	runtime.KeepAlive(req)
	runtime.KeepAlive(clientJSON)
	runtime.KeepAlive(credEx)
	runtime.KeepAlive(credExPtr)
	runtime.KeepAlive(allowList)
	runtime.KeepAlive(saltStruct)
	runtime.KeepAlive(saltValues)
	runtime.KeepAlive(rpIDUTF16)
	runtime.KeepAlive(credTypeUTF16)
	runtime.KeepAlive(hashAlgUTF16)
	runtime.KeepAlive(cancelID)

	if int32(hr) < 0 {
		return nil, formatWebAuthnError(ctx, "WebAuthNAuthenticatorGetAssertion", hr)
	}
	if assertion == nil {
		return nil, errors.New("WebAuthNAuthenticatorGetAssertion returned nil assertion")
	}
	defer func() {
		_, _, _ = procFreeAssertion.Call(uintptr(unsafe.Pointer(assertion)))
	}()

	if assertion.dwVersion < 3 || assertion.pHmacSecret == nil ||
		assertion.pHmacSecret.cbFirst < vault.PasskeySaltLength ||
		assertion.pHmacSecret.cbFirst > maxPasskeyPRFOutputBytes ||
		assertion.pHmacSecret.pbFirst == nil {
		return nil, ErrPRFNotSupported
	}

	prfBuf := make([]byte, assertion.pHmacSecret.cbFirst)
	copy(prfBuf, unsafe.Slice(assertion.pHmacSecret.pbFirst, assertion.pHmacSecret.cbFirst))
	return secret.TakeBytes(prfBuf), nil
}

// startWebAuthnCancellation requests a cancellation GUID from webauthn.dll and cancels the active Win32
// prompt immediately if ctx is cancelled.
func startWebAuthnCancellation(ctx context.Context) (*windows.GUID, func()) {
	if ctx == nil || ctx.Done() == nil {
		return nil, func() {}
	}
	if err := procGetCancellationID.Find(); err != nil {
		return nil, func() {}
	}
	if err := procCancelCurrentOperation.Find(); err != nil {
		return nil, func() {}
	}

	var id windows.GUID
	if hr, _, _ := procGetCancellationID.Call(uintptr(unsafe.Pointer(&id))); int32(hr) < 0 {
		return nil, func() {}
	}

	done := make(chan struct{})
	stopAfter := context.AfterFunc(ctx, func() {
		defer close(done)
		_, _, _ = procCancelCurrentOperation.Call(uintptr(unsafe.Pointer(&id)))
	})
	return &id, func() {
		if !stopAfter() {
			<-done
		}
		runtime.KeepAlive(&id)
	}
}

func buildClientDataJSON(opType, rpID string) ([]byte, error) {
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return nil, fmt.Errorf("generate WebAuthn challenge: %w", err)
	}
	payload := struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
	}{
		Type:        opType,
		Challenge:   base64.RawURLEncoding.EncodeToString(challenge[:]),
		Origin:      "https://" + rpID,
		CrossOrigin: false,
	}
	return json.Marshal(payload)
}

func resolveOwnerHWND() uintptr {
	if hwnd, _, _ := procGetForegroundWindow.Call(); hwnd != 0 {
		return hwnd
	}
	if hwnd, _, _ := procGetConsoleWindow.Call(); hwnd != 0 {
		return hwnd
	}
	hwnd, _, _ := procGetDesktopWindow.Call()
	return hwnd
}

func formatWebAuthnError(ctx context.Context, api string, hr uintptr) error {
	code := uint32(hr)
	switch code {
	case 0x800704C7, 0x80090036, 0x800705B4: // ERROR_CANCELLED, NTE_USER_CANCELLED, ERROR_TIMEOUT
		if ctx != nil && ctx.Err() != nil {
			return fmt.Errorf("%s cancelled: %w", api, ctx.Err())
		}
		return fmt.Errorf("%s cancelled or timed out (HRESULT 0x%08X)", api, code)
	case 0x80090029, 0x80070032: // NTE_NOT_SUPPORTED, ERROR_NOT_SUPPORTED
		return fmt.Errorf("%w (%s HRESULT 0x%08X)", ErrPRFNotSupported, api, code)
	case 0x80090011, 0x80090035: // NTE_NOT_FOUND, NTE_DEVICE_NOT_FOUND
		return fmt.Errorf("%s: matching Passkey credential not found on authenticator (HRESULT 0x%08X)", api, code)
	default:
		return fmt.Errorf("%s failed (HRESULT 0x%08X)", api, code)
	}
}
