package tfa

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConfigAnyOAuthProvider(t *testing.T) {
	assert := assert.New(t)
	c, err := NewConfig([]string{
		"--default-provider", "anyoauth",
		"--providers.anyoauth.client-id=id",
		"--providers.anyoauth.client-secret=secret",
		"--providers.anyoauth.provider=github",
	})
	require.Nil(t, err)

	assert.Equal("anyoauth", c.DefaultProvider)
	assert.Equal("id", c.Providers.AnyOAuth.ClientID)
	assert.Equal("secret", c.Providers.AnyOAuth.ClientSecret)
	assert.Equal("github", c.Providers.AnyOAuth.Provider)

	p, err := c.GetProvider("anyoauth")
	require.Nil(t, err)
	assert.Equal("anyoauth", p.Name())
}
