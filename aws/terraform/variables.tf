variable "region" {
  description = "AWS region for everything"
  type        = string
  default     = "ap-south-1"
}

variable "profile" {
  description = "AWS CLI profile to use (aws configure sso --profile ...)"
  type        = string
  default     = "credguard"
}

variable "instance_type" {
  description = "Free-tier eligible size"
  type        = string
  default     = "t3.micro"
}

variable "ssh_public_key" {
  description = "Public key for SSH to the lab instance"
  type        = string
  default     = "~/.ssh/credguard_ed25519.pub"
}

variable "my_ip" {
  description = "Your public IPv4 for the SSH rule; empty = detect via checkip.amazonaws.com"
  type        = string
  default     = ""
}

variable "ssh_cidrs" {
  description = "Addresses allowed to SSH, e.g. [\"1.2.3.4/32\", \"5.6.7.8/32\"]. Campus networks send traffic out through several public IPs; aws/run.sh finds them. Empty = my_ip only"
  type        = list(string)
  default     = []
}

variable "imds_v1" {
  description = "true: IMDSv1 allowed (the weak setting under test); false: IMDSv2 required"
  type        = bool
  default     = true
}

variable "enable_guardduty" {
  description = "Enable GuardDuty (starts the 30-day trial; destroying deletes findings)"
  type        = bool
  default     = false
}
