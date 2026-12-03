// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package rest

import (
	"net/http"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/core"
	"github.com/gin-gonic/gin"
)

// listGtpPaths godoc
//
//	@Summary		List monitored GTP-U paths
//	@Description	Per-gNB N3 path status from GTP Echo monitoring: state (up/down),
//	              last RTT (ms), echoes sent/lost, consecutive misses.
//	@Tags			GTP
//	@Produce		json
//	@Success		200	{object}	[]core.GtpPathStatus
//	@Router			/gtp_paths [get]
func (h *ApiHandler) listGtpPaths(c *gin.Context) {
	c.IndentedJSON(http.StatusOK, core.GtpPaths())
}
