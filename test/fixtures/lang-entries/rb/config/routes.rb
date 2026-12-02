Rails.application.routes.draw do
  get "/about", to: "pages#about"
  resources :orders
end
