# VULN-10: storage for note attachments, misconfigured on purpose for the IaC scan

resource "aws_s3_bucket" "attachments" {
  bucket = "notes-api-attachments-demo"
}

resource "aws_s3_bucket_public_access_block" "attachments" {
  bucket                  = aws_s3_bucket.attachments.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_security_group" "api" {
  name        = "notes-api"
  description = "Notes API"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
