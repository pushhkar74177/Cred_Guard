output "instance_id" {
  value = aws_instance.lab.id
}

output "public_ip" {
  value = aws_instance.lab.public_ip
}

output "private_ip" {
  value = aws_instance.lab.private_ip
}

output "ssh" {
  value = "ssh -p 443 -i ~/.ssh/credguard_ed25519 ubuntu@${aws_instance.lab.public_ip}"
}

output "data_bucket" {
  value = aws_s3_bucket.data.id
}

output "trail_bucket" {
  value = aws_s3_bucket.trail.id
}

output "role_name" {
  value = aws_iam_role.instance.name
}

output "region" {
  value = data.aws_region.current.name
}

output "guardduty_detector_id" {
  value = var.enable_guardduty ? aws_guardduty_detector.lab[0].id : ""
}
