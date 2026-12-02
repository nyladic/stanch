package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/status", status)
	r.POST("/orders", authMiddleware(), createOrder)
	r.Run()
}
