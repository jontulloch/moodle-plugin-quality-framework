<?php
// Isolated static control. Never execute or install.
$db=new \PDO($dsn); mysqli_connect($host); pg_query($connection,$query);
