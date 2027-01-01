package provider

import (
	"context"
	"errors"

	"github.com/coreos/go-oidc"
	"golang.org/x/oauth2"
)

// DefaultAnyOAuthIssuerURL is the shared AnyOAuth OpenID Connect issuer.
const DefaultAnyOAuthIssuerURL = "https://api.anyoauth.com"

// AnyOAuth provider
type AnyOAuth struct {
	IssuerURL    string `long:"issuer-url" env:"ISSUER_URL" description:"AnyOAuth issuer URL (default: https://api.anyoauth.com)"`
	ClientID     string `long:"client-id" env:"CLIENT_ID" description:"Client ID"`
	ClientSecret string `long:"client-secret" env:"CLIENT_SECRET" description:"Client Secret" json:"-"`
	Provider     string `long:"provider" env:"PROVIDER" description:"Upstream AnyOAuth provider (google, github, email); blank uses the project default"`

	OAuthProvider

	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
}

// Name returns the name of the provider
func (a *AnyOAuth) Name() string {
	return "anyoauth"
}

// Setup performs validation and setup
func (a *AnyOAuth) Setup() error {
	if a.ClientID == "" || a.ClientSecret == "" {
		return errors.New("providers.anyoauth.client-id, providers.anyoauth.client-secret must be set")
	}

	if a.IssuerURL == "" {
		a.IssuerURL = DefaultAnyOAuthIssuerURL
	}

	var err error
	a.ctx = context.Background()

	// Discover AnyOAuth's OpenID Connect endpoints
	a.provider, err = oidc.NewProvider(a.ctx, a.IssuerURL)
	if err != nil {
		return err
	}

	// Create oauth2 config
	a.Config = &oauth2.Config{
		ClientID:     a.ClientID,
		ClientSecret: a.ClientSecret,
		Endpoint:     a.provider.Endpoint(),
		Scopes:       []string{oidc.ScopeOpenID, "profile", "email"},
	}

	// Create OIDC verifier
	a.verifier = a.provider.Verifier(&oidc.Config{
		ClientID: a.ClientID,
	})

	return nil
}

// GetLoginURL provides the login url for the given redirect uri and state
func (a *AnyOAuth) GetLoginURL(redirectURI, state string) string {
	config := a.ConfigCopy(redirectURI)
	var options []oauth2.AuthCodeOption
	if a.Resource != "" {
		options = append(options, oauth2.SetAuthURLParam("resource", a.Resource))
	}
	if a.Provider != "" {
		options = append(options, oauth2.SetAuthURLParam("provider", a.Provider))
	}
	return config.AuthCodeURL(state, options...)
}

// ExchangeCode exchanges the given redirect uri and code for a token
func (a *AnyOAuth) ExchangeCode(redirectURI, code string) (string, error) {
	token, err := a.OAuthExchangeCode(redirectURI, code)
	if err != nil {
		return "", err
	}

	// Extract ID token
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok {
		return "", errors.New("Missing id_token")
	}

	return rawIDToken, nil
}

// GetUser uses the given token and returns a complete provider.User object
func (a *AnyOAuth) GetUser(token string) (User, error) {
	var user User

	// Parse & Verify ID Token
	idToken, err := a.verifier.Verify(a.ctx, token)
	if err != nil {
		return user, err
	}

	// Extract claims
	if err := idToken.Claims(&user); err != nil {
		return user, err
	}

	return user, nil
}
