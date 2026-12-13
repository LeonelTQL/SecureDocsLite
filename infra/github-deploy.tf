# Continuous deployment from GitHub Actions without stored AWS keys.
# A push to main gets a short-lived OIDC token, assumes the role below and runs one fixed SSM
# document on the instance. The role cannot run arbitrary commands such as AWS-RunShellScript.

variable "github_subject_prefix" {
  description = "OIDC sub prefix of the repository allowed to deploy. The repository uses GitHub's immutable subject format, which pins the owner and repository IDs so a renamed or recreated repository cannot reuse the trust."
  type        = string
  default     = "repo:LeonelTQL@132863688/SecureDocsLite@1495221368"
}

resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

data "aws_iam_policy_document" "github_assume" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Only workflows running on the main branch of this repository.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["${var.github_subject_prefix}:ref:refs/heads/main"]
    }
  }
}

resource "aws_iam_role" "github_deploy" {
  name                 = "${local.name}-github-deploy"
  assume_role_policy   = data.aws_iam_policy_document.github_assume.json
  max_session_duration = 3600
}

resource "aws_ssm_document" "deploy" {
  name          = "${local.name}-deploy"
  document_type = "Command"

  content = jsonencode({
    schemaVersion = "2.2"
    description   = "Update SecureDocs Lite to origin/main and redeploy it."
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "deploy"
      inputs = {
        timeoutSeconds = "1800"
        runCommand = [
          "set -e",
          "cd /opt/securedocs",
          # flock serializes overlapping pushes; the repo is mirrored exactly, untracked .env and certs stay.
          "flock /var/lock/securedocs-deploy sh -c 'git fetch --quiet origin main && git reset --quiet --hard origin/main && bash deploy/deploy.sh ${local.domain}'",
        ]
      }
    }]
  })
}

data "aws_iam_policy_document" "github_deploy" {
  statement {
    sid       = "RunOnlyTheDeployDocumentOnThisInstance"
    actions   = ["ssm:SendCommand"]
    resources = [aws_ssm_document.deploy.arn, aws_instance.app.arn]
  }

  # GetCommandInvocation does not support resource-level permissions.
  statement {
    sid       = "ReadTheDeployResult"
    actions   = ["ssm:GetCommandInvocation"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "github_deploy" {
  name   = "deploy"
  role   = aws_iam_role.github_deploy.id
  policy = data.aws_iam_policy_document.github_deploy.json
}

output "github_deploy_role_arn" {
  value = aws_iam_role.github_deploy.arn
}

output "deploy_document_name" {
  value = aws_ssm_document.deploy.name
}
