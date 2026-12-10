provider "aws" {
  region = "ap-south-1"
}

resource "aws_s3_bucket" "kyc_archive" {
  bucket = "fintech-kyc-prod-archive"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "kyc_block" {
  bucket                  = aws_s3_bucket.kyc_archive.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_security_group" "prod_ssh" {
  name = "prod-bastion-vpn"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.24.0.0/16"]
  }
}

resource "aws_db_instance" "ledger_rds" {
  identifier        = "core-ledger-db"
  engine            = "postgres"
  storage_encrypted = true
}
