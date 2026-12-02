defmodule Auth do
  def login(password), do: Repo.query("SELECT 1 WHERE pw = $1", [password])
end
