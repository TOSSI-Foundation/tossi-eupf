// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package rest

import (
	"net/http"
	"strconv"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/ebpf"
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
		log.Warn().Err(err).Msg("URR map could not be read")
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
	} else {
		c.IndentedJSON(http.StatusOK, elements)
	}
}

type SetUrrLimitsBody struct {
	VolThreshold uint64 `json:"vol_threshold"`
	VolQuota     uint64 `json:"vol_quota"`
}

// setUrrLimits godoc
//
//	@Summary		Set URR volume threshold/quota
//	@Description	Set the total-volume reporting threshold and/or quota on a URR slot
//	              (counters are preserved; reached-flags are cleared so limits re-arm).
//	@Tags			URR
//	@Accept			json
//	@Produce		json
//	@Param			id		path	int					true	"URR internal id"
//	@Param			limits	body	SetUrrLimitsBody	true	"limits"
//	@Router			/urr_map/{id} [put]
func (h *ApiHandler) setUrrLimits(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 32)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid URR id"})
		return
	}
	var body SetUrrLimitsBody
	if err := c.BindJSON(&body); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := ebpf.SetUrrLimits(h.BpfObjects.IpEntrypointObjects.UrrMap, uint32(id), body.VolThreshold, body.VolQuota); err != nil {
		log.Warn().Err(err).Msg("URR limits could not be set")
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.IndentedJSON(http.StatusOK, gin.H{"id": id, "vol_threshold": body.VolThreshold, "vol_quota": body.VolQuota})
}
