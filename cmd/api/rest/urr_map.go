package rest

import (
	"net/http"

	"github.com/edgecomllc/eupf/cmd/ebpf"
	"github.com/gin-gonic/gin"
	"github.com/rs/zerolog/log"
)

// listUrrMapContent godoc
//
//	@Summary		List URR map content
//	@Description	List URR map content (per-URR uplink/downlink volume and packet counters)
//	@Tags			URR
//	@Produce		json
//	@Success		200	{object}	[]ebpf.UrrMapElement
//	@Router			/urr_map [get]
func (h *ApiHandler) listUrrMapContent(c *gin.Context) {
	if elements, err := ebpf.ListUrrMapContents(h.BpfObjects.IpEntrypointObjects.UrrMap); err != nil {
		log.Info().Msgf("Error reading URR map: %s", err.Error())
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	} else {
		c.IndentedJSON(http.StatusOK, elements)
	}
}
