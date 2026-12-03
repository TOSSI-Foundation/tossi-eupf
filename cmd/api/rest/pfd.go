// SPDX-FileCopyrightText: 2026 coRAN LABS Private Limited
// SPDX-FileCopyrightText: 2026 TOSSI Foundation
// SPDX-License-Identifier: Apache-2.0

package rest

import (
	"net/http"

	"github.com/gin-gonic/gin"
)

// listPFDs godoc
//
//	@Summary		List application PFDs
//	@Description	List the application-ID -> flow-description mappings provisioned via
//	              the PFCP PFD Management procedure.
//	@Tags			PFD
//	@Produce		json
//	@Success		200	{object}	[]core.AppPFD
//	@Router			/pfds [get]
func (h *ApiHandler) listPFDs(c *gin.Context) {
	c.IndentedJSON(http.StatusOK, h.PfcpSrv.GetAppPFDs())
}
