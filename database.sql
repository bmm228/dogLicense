DROP DATABASE if exists dog_license;
CREATE DATABASE dog_license;
USE dog_license;

CREATE TABLE users (
    uid int AUTO_INCREMENT PRIMARY KEY,
    username varchar(100) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL
);

CREATE TABLE owners (
	oid INT AUTO_INCREMENT PRIMARY KEY,
	fname VARCHAR(25) NOT NULL,
    lname VARCHAR(25) NOT NULL,
    telephone VARCHAR(15) NOT NULL,
    dob DATE NOT NULL,
    street VARCHAR(100) NOT NULL,
    township VARCHAR(50) NOT NULL,
    city VARCHAR(50) NOT NULL,
    state VARCHAR(50) NOT NULL,
    zip VARCHAR(10) NOT NULL,
    email VARCHAR(100) NOT NULL
);

CREATE TABLE doginfo (
	did int AUTO_INCREMENT PRIMARY KEY,
    entrydate date NOT NULL,
    dname varchar(100) NOT NULL,
    age int NOT NULL,
    breed varchar(100) NOT NULL,
    color varchar(50) NOT NULL,
    gender varchar(6) NOT NULL,
    oid varchar(6) references owners(oid)
);

INSERT INTO users (username, password_hash)
VALUES ('pbkdf2:sha256:1000000$hsNsBU2Y$6e44f668857272ea3e92ea03cae8286e7395a924b02b569cb9ed837658e099e2')

SELECT * FROM users;

INSERT INTO users (username, password_hash)
VALUES ('Admin', '32768:8:1$JgPgD4UoXuxgRKEV$4421067114d19a113403d31cd7aa8e82a84e897768f36cf00991b854b790f5bf70727ae6efe3cac872b71c82299812a7e46da3e78e14853973d9ce0f27eb1406');

select * from owners;