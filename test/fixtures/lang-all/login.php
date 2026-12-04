<?php
function login($password) { return mysqli_query($db, "SELECT * FROM users WHERE pw = " . $password); }
