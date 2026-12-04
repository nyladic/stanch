package main

import "github.com/labstack/echo/v4"

func main() {
	e := echo.New()
	e.GET("/open", open)
	e.DELETE("/users/:id", removeUser, jwtAuth)
	e.Start(":1323")
}
