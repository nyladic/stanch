class Billing
  def charge(token)
    system("stripe charge #{token}")
  end
end
