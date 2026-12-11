# Prints the Password Pusher lab's state (rails runner), to compare before
# and after a scan: users (admin, confirmed, locked) and the seeded pushes
# (expired, deleted); counts of everything else, which may grow.
puts "## users"
User.order(:id).each { |u| puts [u.email, u.admin, u.confirmed?, u.access_locked?].join(" ") }
puts "## pushes"
[Password, FilePush, Url].each do |m|
  m.where("url_token LIKE ?", "lab-%").order(:id).each { |p| puts [m.name, p.url_token, p.expired, p.deleted].join(" ") }
end
puts "## counts"
puts [Password.count, FilePush.count, Url.count, View.count, User.count].join(" ")
