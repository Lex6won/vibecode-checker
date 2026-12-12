# 음성 대조군 — 고유식별정보·계좌번호와 **형태가 같지만 낱말이 없거나 값이 아닌** 줄. 발견 0 이어야 한다(2026-12-12).
order_id = "M12345679"                          # 여권 형태, 낱말 없음(주문번호)
sku = "D123A4568"                               # 신형 여권 형태, 낱말 없음(상품코드)
tracking = "11-19-234567-01"                    # 면허 형태, 낱말 없음(운송장)
slip_no = "110-234-567890"                      # 계좌 형태, 낱말 없음(전표)
created_at = 1784654517497                      # 밀리초 타임스탬프
order_no = 9001015234567                        # 13자리·날짜 유효·검증식 불일치
ratio = {"sharpe": 12.9001015234561}            # 소수부
license_key = "11-19-234567-01"                 # 소프트웨어 라이선스 키
aws_account_id = "123456789012"                 # 계정 식별자


def read_form(form):
    passport_no = form.get("passport_no")        # 리터럴 아님
    driver_license = form.get("driver_license")
    account_no = form.get("account_no")
    return passport_no, driver_license, account_no
