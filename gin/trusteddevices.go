package gin

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"
)

const (
	// PathTrustedDevices lists the signed-in user's remembered devices.
	PathTrustedDevices = "/trusted-devices"
	// PathTrustedDeviceRevoke removes one, by id.
	PathTrustedDeviceRevoke = PathTrustedDevices + "/:id"
)

// TrustedDevices is the slice of identity's *Service the routes need.
type TrustedDevices interface {
	ListTrustedDevices(ctx context.Context, userID string) ([]identityauth.TrustedDevice, error)
	RevokeTrustedDevice(ctx context.Context, userID, deviceID string) error
}

// TrustedDeviceRoutes mounts the device management of the signed-in user:
// GET /trusted-devices and DELETE /trusted-devices/:id. Mount them behind
// RequireAuth and RequireSession; an impersonation token should be refused by
// the application (RejectImpersonation).
type TrustedDeviceRoutes struct {
	Service TrustedDevices
}

// trustedDeviceView is the client-safe projection: never the token hash.
type trustedDeviceView struct {
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ID         string     `json:"id"`
	UserAgent  string     `json:"user_agent"`
	IP         string     `json:"ip"`
}

type trustedDevicesResponse struct {
	Devices []trustedDeviceView `json:"devices"`
}

// Register mounts the routes.
func (r TrustedDeviceRoutes) Register(g gin.IRoutes) error {
	if r.Service == nil {
		return ErrRoutesConfig
	}
	g.GET(PathTrustedDevices, r.list)
	g.DELETE(PathTrustedDeviceRevoke, r.revoke)

	return nil
}

func (r TrustedDeviceRoutes) list(c *gin.Context) {
	claims, ok := sessionClaims(c, nil)
	if !ok {
		return
	}
	devices, err := r.Service.ListTrustedDevices(c.Request.Context(), claims.UserID)
	if err != nil {
		AbortError(c, err)
		return
	}
	views := make([]trustedDeviceView, 0, len(devices))
	for _, d := range devices {
		views = append(views, trustedDeviceView{
			ID: d.ID, UserAgent: d.UserAgent, IP: d.IP,
			CreatedAt: d.CreatedAt, ExpiresAt: d.ExpiresAt, LastUsedAt: d.LastUsedAt,
		})
	}
	c.JSON(http.StatusOK, trustedDevicesResponse{Devices: views})
}

func (r TrustedDeviceRoutes) revoke(c *gin.Context) {
	claims, ok := sessionClaims(c, nil)
	if !ok {
		return
	}
	id := c.Param("id")
	if id == "" {
		AbortError(c, errors.New("identitygin: missing device id"))
		return
	}
	if err := r.Service.RevokeTrustedDevice(c.Request.Context(), claims.UserID, id); err != nil {
		AbortError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}
