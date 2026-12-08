#!/bin/bash
users=(
  manju
  senthil
  akanksha
  ganesh
  suresh
  ravi
  tejas
  prabhjot
  madhulatha
  arjun
  priya
  kiran
  deepak
  kavya
  naveen
  pooja
  rahul
  sneha
  anand
  divya
)

groups=(Developers Testers DevOps Admins ReadOnly)

for i in "${!users[@]}"; do
  user="${users[$i]}"
  group="${groups[$((i % 5))]}"

  aws iam create-user --user-name "$user" &&
  aws iam add-user-to-group \
    --user-name "$user" \
    --group-name "$group"

done