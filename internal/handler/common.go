package handler

import (
	"github.com/gin-gonic/gin"
	"net/http"
)

type Response struct {
	Code int         `json:"code"`
	Msg  string      `json:"msg"`
	Data interface{} `json:"data"`
}

var SUCCESS = "success"

func NoRoute(c *gin.Context) {
	c.JSON(http.StatusNotFound, gin.H{"message": "404 Not Found"})
}