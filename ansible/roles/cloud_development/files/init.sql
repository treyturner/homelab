\getenv coder_password CODER_DB_PASSWORD
CREATE ROLE coder LOGIN PASSWORD :'coder_password';
CREATE DATABASE coder OWNER coder;
