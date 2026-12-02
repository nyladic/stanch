defmodule AppWeb.Router do
  use AppWeb, :router

  scope "/", AppWeb do
    pipe_through :browser
    get "/", PageController, :home
  end

  scope "/account", AppWeb do
    pipe_through [:browser, :require_authenticated_user]
    get "/settings", UserController, :edit
  end
end
