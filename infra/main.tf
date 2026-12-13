# Infrastructure for the public SecureDocs Lite deployment.
# Only the host lives here: the application runs with Docker Compose on the instance.
# No secret ever passes through Terraform, because the state file stores values in plain text.

terraform {
  required_version = ">= 1.6"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

variable "profile" {
  description = "AWS CLI profile that owns the deployment."
  type        = string
  default     = "iso-espe"
}

variable "region" {
  description = "AWS region for every resource."
  type        = string
  default     = "us-east-1"
}

variable "availability_zone" {
  description = "Zone pinned because t4g instances are not offered in every zone of us-east-1."
  type        = string
  default     = "us-east-1a"
}

variable "instance_type" {
  description = "The account is on the AWS Free plan, which only allows free-tier-eligible types; cloud-init adds swap to cover the 2 GiB."
  type        = string
  default     = "t4g.small"
}

provider "aws" {
  profile = var.profile
  region  = var.region

  default_tags {
    tags = {
      Project   = "securedocs-lite"
      ManagedBy = "terraform"
    }
  }
}

locals {
  name = "securedocs-lite"
}

data "aws_vpc" "default" {
  default = true
}

data "aws_subnet" "default" {
  vpc_id            = data.aws_vpc.default.id
  availability_zone = var.availability_zone
  default_for_az    = true
}

data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/24.04/stable/current/arm64/hvm/ebs-gp3/ami-id"
}

resource "aws_security_group" "web" {
  name        = "${local.name}-web"
  description = "SecureDocs Lite: HTTPS and the HTTP redirect only"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.web.id
  description       = "HTTP, redirected to HTTPS and used for ACME challenges"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.web.id
  description       = "HTTPS over TCP only, so captures show TLS instead of QUIC"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "all" {
  security_group_id = aws_security_group.web.id
  description       = "Image pulls, package updates and certificate issuance"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = "${local.name}-instance"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

# Session Manager replaces SSH, so port 22 stays closed.
resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "instance" {
  name = "${local.name}-instance"
  role = aws_iam_role.instance.name
}

resource "aws_instance" "app" {
  ami                    = data.aws_ssm_parameter.ubuntu.insecure_value
  instance_type          = var.instance_type
  subnet_id              = data.aws_subnet.default.id
  vpc_security_group_ids = [aws_security_group.web.id]
  iam_instance_profile   = aws_iam_instance_profile.instance.name
  user_data              = file("${path.module}/cloud-init.sh")

  metadata_options {
    http_tokens = "required"
  }

  root_block_device {
    volume_size = 30
    volume_type = "gp3"
    encrypted   = true
  }

  # A newer AMI or bootstrap script must never replace the host: its disk holds the data and the keys.
  lifecycle {
    ignore_changes = [ami, user_data]
  }

  tags = {
    Name = local.name
  }
}

resource "aws_eip" "app" {
  domain   = "vpc"
  instance = aws_instance.app.id

  tags = {
    Name = local.name
  }
}

locals {
  domain = "${replace(aws_eip.app.public_ip, ".", "-")}.sslip.io"
}

output "instance_id" {
  value = aws_instance.app.id
}

output "public_ip" {
  value = aws_eip.app.public_ip
}

output "domain" {
  value = local.domain
}

output "url" {
  value = "https://${local.domain}"
}
