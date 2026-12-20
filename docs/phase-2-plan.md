# NetSteer 2단계 구현 계획: 지정 대역 망과 PC 전체 어댑터 순서

기준: `docs/design.md`, 지금 `main`(81118d6)의 코드, 그리고 2026년 12월 20일 GB님의 답.

이름이 겹치지 않게 적어 둔다. `docs/implementation-plan.md`의 "1단계~5단계"는 설계 1단계를 나눈 작업 순서다. 이 문서는 설계 1단계 다음에 하는 **2단계** 작업이다.

## 0. 범위가 정해진 과정(2026-12-20)

- 처음 안은 설계대로 앱별 출구를 바꾸는 WFP 커널 드라이버였다. 커널 드라이버는 보안 부팅이 켜진 PC에 올리려면 Microsoft 서명이 필요하고, 그 서명에는 회사 명의의 EV 코드 서명 인증서가 필요하다. GB님 답: **인증서는 앞으로 오랫동안 마련하지 않는다.** 드라이버는 뺀다.
- 서명 없이 앱 하나만 바꾸는 범용 방법(사용자 모드 API 후킹)도 검토했으나 GB님이 **빼기로 했다.** 회사 보안 프로그램이 막을 위험이 크다.
- GB님이 풀고 싶은 문제는 앱들이 Windows의 **첫 번째 어댑터나 메트릭 순위가 가장 높은 어댑터의 IP**를 가져가는 것이다. 그래서 2단계는 아래 두 기능이다.
  - **가. 지정 대역만 쓰는 망**: 1순위 망은 정한 대역만 쓰고, 나머지 트래픽은 2·3순위 망으로 넘긴다.
  - **나. NetSteer 기준 어댑터 순서**: NetSteer에서 정한 순서대로 PC 전체의 어댑터 순서와 메트릭을 맞춘다. 앱이 "첫 번째 어댑터"나 "메트릭 1순위"를 고르면 NetSteer가 정한 망이 나오게 한다.
- 앱별 출구 지정("이 앱은 이 망으로")은 이번에도 만들지 않는다. 앱 규칙은 지금처럼 "이 망 사용 금지"만 동작한다.

## 1. 기능 가: 지정 대역만 쓰는 망

**지금(main)으로 이미 되는 것**

- 대역 규칙 "이 대역은 ○○ 망으로"(1순위 망, 대체 망, 둘 다 없을 때 그대로·막음). 그 대역 경로가 가장 긴 일치라 대표망보다 먼저 쓰인다.
- 대표망 순서(`primary.order`)에서 어떤 망을 빼면 그 망은 가장 높은 메트릭(`Planner.UnlistedMetric` = 500)을 받아 나머지 트래픽이 다른 망으로 나간다. 기본 경로는 지우지 않고 메트릭만 올린다.

**새로 만드는 것**

- 망 설정에 `"rangesOnly": true`("지정 대역만 쓰기"). 켜면 그 망은 대표망 계산에서 빠진다(`primary.order`에 남아 있어도). 설정 파일의 다른 부분은 바꾸지 않는다.
- 경고
  - "지정 대역만" 망을 쓰는 대역 규칙이 하나도 없으면 경고(`RangesOnlyUnused`).
  - 대표망 순서의 다른 망이 모두 끊겨 "지정 대역만" 망이 남은 유일한 출구가 되면 경고(`RangesOnlyLastExit`): "다른 망이 없어 나머지 트래픽도 이 망으로 나갑니다".
- 다른 망이 모두 끊겼을 때: **그대로 둔다**(그 망이 마지막 출구). 기본 경로를 지우지 않는 1단계 원칙과 같고, 인터넷이 아예 끊기는 일을 막는다. GB님이 이 질문(4번)에 따로 답하지 않아 추천대로 정했다.
- 설정 프로그램: 망 편집에 "지정 대역만 쓰기" 선택, 대표망 순서 화면에 그 망을 "지정 대역만"으로 표시하고 순서에서 제외됨을 보여 준다.
- 정책: 관리 모드에서 정책이 정한 망의 정의(`rangesOnly` 포함)는 지금처럼 정책 쪽이 이긴다.

## 2. 기능 나: NetSteer 기준 어댑터 순서

**Windows 동작(확인한 것)**

- Microsoft 문서(Windows Server "Configure the Order of Network Interfaces")에 따르면 Windows 10과 Windows Server 2016부터는 어댑터 바인딩 순서를 바꾸는 방법(고급 설정, `INetCfgComponentBindings::MoveBefore/MoveAfter`)이 **없어졌고**, 대신 **어댑터가 목록에 나오는 순서를 IPv4 또는 IPv6 인터페이스 메트릭이 정한다**(`GetAdaptersAddresses`). 경로 선택도 경로 메트릭과 인터페이스 메트릭의 합으로 정해진다.
- 그래서 "첫 번째 어댑터"와 "메트릭 1순위"는 둘 다 **인터페이스 메트릭**으로 맞출 수 있다. 다른 방법(바인딩 순서 레지스트리 등)은 최신 Windows에서 쓰지 않는다.

**지금(main)으로 이미 되는 것**

- NetSteer가 아는 망의 어댑터는 메트릭을 고정한다: 대표망 5, 나머지 대표망 순서대로 100부터, 순서에 없는 망 500. 이 어댑터들 사이의 목록 순서는 이미 NetSteer 순서다.

**새로 만드는 것**

- **NetSteer가 모르는 어댑터**(어떤 망에도 맞지 않는 어댑터, 예: 가상 머신용 vEthernet, Docker, 블루투스 PAN)는 지금 자동 메트릭 그대로라, 자동 메트릭이 낮으면 NetSteer 망들 사이나 앞에 끼어 "첫 번째 어댑터"가 될 수 있다. 옵션 `primary.orderAllAdapters`(기본 켬)를 켜면 이 어댑터들도 메트릭을 NetSteer 망보다 뒤(`Planner.UnmanagedMetric` = 900)로 고정한다. 저널에 기록되어 복원·기본값 복원·제거 때 자동 메트릭으로 돌아간다.
  - **VPN 어댑터와 읽기 전용 망은 건드리지 않는다**(1단계 금지 규칙 그대로). 그래서 VPN 어댑터의 메트릭이 낮으면 VPN이 목록 앞에 올 수 있다. 이것은 회사 VPN 동작이라 바꾸지 않고, 현황에 그대로 보여 준다.
  - 꺼진 어댑터(연결 안 됨)와 주소가 없는 어댑터는 건드리지 않는다.
  - 전체 터널 VPN이 연결된 동안에는 1단계처럼 메트릭을 바꾸지 않는다.
- **IPv4와 IPv6를 같게**: 목록 순서는 IPv4나 IPv6 메트릭으로 정해지므로 두 주소 체계에 같은 값을 넣는다(지금도 같은 값이다. 테스트로 묶어 둔다).
- **순서 확인**: 적용 후 점검 단계에서 Windows가 실제로 돌려주는 어댑터 목록 순서를 읽어, NetSteer가 기대한 순서와 다르면 경고(`AdapterOrderMismatch`, 복원은 하지 않음). 현황 화면에 "Windows 어댑터 순서"(실제 순서, 어느 망인지, 메트릭)를 보여 준다.
- **이 기능이 못 하는 것**: 앱이 어댑터를 이름이나 설치 순서로 고르거나, 앱 자체 설정으로 고정한 경우는 바꾸지 못한다. 실제 앱이 메트릭 순서를 따르는지는 GB님 PC에서 확인해야 한다.

## 3. 인터페이스 설계

```csharp
// NetworkProfile
public bool RangesOnly { get; init; }

// PrimarySettings
public bool OrderAllAdapters { get; init; } = true;

// Planner
public const int UnmanagedMetric = 900;

// Core.Planning.AdapterOrder (순수 함수)
IReadOnlyList<Guid> Expected(HostSnapshot host, DesiredState desired);   // 계획대로 바뀐 뒤 기대하는 목록 순서
Issue? Compare(IReadOnlyList<Guid> expected, HostSnapshot actual);        // 다르면 AdapterOrderMismatch

// IssueCode 추가
RangesOnlyUnused, RangesOnlyLastExit, AdapterOrderMismatch
```

- `PlanBuilder.PlanPrimary`: 대표망 후보 = `primary.order`에서 `rangesOnly` 망을 뺀 것. `OtherMetric`도 같은 목록 기준(`rangesOnly` 망은 500). `orderAllAdapters`면 매치되지 않은 어댑터(VPN·꺼짐·주소 없음 제외)에 900을 두 주소 체계 모두 넣는다.
- `AdapterOrder.Expected`: 메트릭을 바꿀 어댑터는 계획 값, 안 바꾸는 어댑터(VPN 등)는 지금 메트릭으로 정렬한다. 같은 메트릭끼리 Windows 순서는 알 수 없으므로 비교하지 않는다.
- `HostSnapshot.Adapters`는 Windows가 돌려준 순서 그대로 둔다(Platform이 그렇게 읽는지 확인하고, 아니면 고친다).
- `Engine` 점검 단계: 메트릭을 바꾼 경우 호스트를 다시 읽어 순서를 비교하고 경고만 남긴다.
- 화면: 망 편집에 "지정 대역만 쓰기", 대표망 화면에 "모든 어댑터 순서 맞추기"(기본 켬), 현황에 "Windows 어댑터 순서".

## 4. 테스트 범위

기능 가(Linux 단위 테스트)

- [MUST] `rangesOnly` 망은 대표망 순서에 있어도 대표망이 되지 않고 메트릭 500을 받는다
- [MUST] 그 망을 쓰는 대역 규칙 경로는 그대로 들어간다
- [MUST] 2순위 망이 끊기면 3순위가 대표망이 된다
- [MUST] 다른 망이 모두 끊기면 대표망은 없고, 그 망의 기본 경로는 그대로이며 `RangesOnlyLastExit` 경고
- [MUST] 그 망을 쓰는 대역 규칙이 없으면 `RangesOnlyUnused` 경고
- [MUST] 기존 설정 파일(`rangesOnly` 없음)은 지금과 똑같이 계획된다
- [MUST] 설정 파일 읽기·쓰기(JSON)에 `rangesOnly`, `orderAllAdapters`

기능 나(Linux 단위 테스트)

- [MUST] `orderAllAdapters`가 켜지면 매치되지 않은 연결된 어댑터가 IPv4·IPv6 모두 900을 받는다
- [MUST] VPN 어댑터, 꺼진 어댑터는 메트릭 항목이 없다
- [MUST] `orderAllAdapters`가 꺼지면 지금과 같다
- [MUST] 전체 터널 VPN 연결 중에는 어떤 메트릭도 바꾸지 않는다
- [MUST] NetSteer가 넣는 메트릭은 같은 어댑터에서 IPv4와 IPv6가 같다
- [MUST] 기대 순서 계산: 대표망 → 나머지 순서 → 지정 대역 망·순서에 없는 망 → 모르는 어댑터, 안 바꾸는 어댑터(VPN)는 지금 메트릭 자리에 끼움
- [MUST] 순서 비교: 같으면 경고 없음, 다르면 `AdapterOrderMismatch`, 같은 메트릭끼리 순서는 비교하지 않음
- [MUST] 기본값 복원이 모르는 어댑터의 메트릭도 자동으로 되돌린다(저널)

서비스와 화면(Linux, 가짜 Platform)

- [MUST] 적용 후 점검에서 실제 순서가 다르면 경고가 결과에 들어가고 복원은 하지 않는다
- [MUST] 망 편집과 대표망 화면 모델의 새 선택, 현황의 어댑터 순서

GB님 PC

- [MUST] 두 랜 카드에서 대표망을 바꾸면 Windows 어댑터 목록 순서(현황 화면)가 따라 바뀐다
- [MUST] 문제가 된 앱이 바뀐 순서의 IP를 가져간다

## 5. 이 환경에서 확인할 수 없는 것

- 실제 Windows에서 메트릭을 바꿨을 때 어댑터 목록 순서가 문서대로 바뀌는지(CI 실행기는 어댑터가 하나다).
- 문제가 된 앱이 메트릭 순서를 따르는지.
- 가상 머신·Docker 어댑터의 메트릭을 올렸을 때 그 프로그램들이 문제없는지.
