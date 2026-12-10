provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "kyc_archive" {
  bucket = "fintech-kyc-prod-archive"
  acl    = "public-read"
}

resource "aws_security_group" "prod_ssh" {
  name = "prod-bastion-open"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "ledger_rds" {
  identifier        = "core-ledger-db"
  engine            = "postgres"
  storage_encrypted = false
  password          = "SuperSecretProd123!"
}

resource "aws_iam_policy" "admin_wildcard" {
  name = "legacy-service-admin"
  policy = jsonencode({
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
