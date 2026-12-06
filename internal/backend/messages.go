package backend

const (
	MsgSuccess             = "PC에 신호를 보냈습니다."
	MsgMethodNotAllowed    = "허용되지 않은 메서드입니다."
	MsgShortRateLimited    = "잠시 후 다시 시도해주세요."
	MsgLongRateLimited     = "요청 한도를 초과했습니다. 잠시 후 다시 시도해주세요."
	MsgUnsupportedCharset  = "지원하지 않는 문자 인코딩입니다."
	MsgUnsupportedEncoding = "지원하지 않는 콘텐츠 인코딩입니다."
	MsgBodyTooLarge        = "요청 본문이 너무 큽니다."
	MsgInvalidJSON         = "잘못된 JSON 형식입니다."
	MsgMissingParams       = "IP 또는 MAC 주소가 누락되었습니다."
	MsgInvalidMAC          = "유효하지 않은 MAC 주소 형식입니다."
	MsgInvalidPort         = "유효하지 않은 포트 번호입니다."
	MsgInvalidHost         = "유효하지 않은 IP 또는 도메인입니다."
	MsgIPv6Unsupported     = "IPv6 대상은 지원하지 않습니다."
	MsgHostNotFound        = "도메인의 IPv4 주소를 찾을 수 없습니다."
	MsgLookupFailed        = "도메인 조회에 실패했습니다. 잠시 후 다시 시도해주세요."
	MsgForbiddenTarget     = "허용되지 않은 대상 주소입니다."
	MsgServerBusy          = "서버가 혼잡합니다. 잠시 후 다시 시도해주세요."
	MsgSendFailed          = "서버 오류로 전송에 실패했습니다."
	MsgInternalError       = "서버 오류가 발생했습니다."
	MsgPrefetchRejected    = "프리페치 요청은 허용되지 않습니다."
)
