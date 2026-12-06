// DELIBERATELY VULNERABLE LAB. Fictional values.
const mysql = require('mysql2/promise');
const pool = mysql.createPool('mysql://shop_app:Wq3rT8yU1iO5pL2k@db.lab.test:3306/shop');
module.exports = { query: (sql) => pool.query(sql).then(([rows]) => rows) };
