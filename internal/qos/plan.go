package qos

import "math"

// 本檔是純計算，不接觸系統。速率單位一律是每秒位元數。

const (
	mbit = 1e6
	// maxFactor 是總速率相對於填寫值的上限。留 5% 讓排隊發生在本機，而不是在電信商的設備。
	maxFactor = 0.95
	// minFactor 是自動調降的下限，避免因為其他原因造成的延遲而把線路限得太死。
	minFactor = 0.5
	// spare 是替即將加入的使用者預留的名額：目前每 4 人就多算 1 人。
	spare = 1.25
	// soloShare 是多人使用時單一使用者最多能借到的比例，剩下的讓其他人的新連線不必等待。
	soloShare = 0.9
	// systemShare 是本機與尚未歸類流量的保底比例，從冗餘中撥出。
	systemShare = 0.05
	// minRate 是任何類別的最低保底，核心對過低的速率不精確。
	minRate = 16e3
)

// plan 是一條線路其中一個方向的分配結果。
type plan struct {
	total     float64 // 整條線路的整形速率
	guarantee float64 // 每位使用者的保底
	ceil      float64 // 每位使用者借用後的上限
	system    float64 // 本機與未歸類流量的保底
}

// allocate 計算分配。
//
// line 是使用者填寫的速率，factor 是目前的調整比例，known 是最近上線的人數，active 是正在大量使用的人數，
// expected 是預計分到這條線路的人數，limit 是每人上限（0 為不限制）。
//
// 保底依 known 計算而不是 active：核心一定會先送出保底內的流量，若依 active 計算，
// 閒置的人同時開始使用時，保底總和會瞬間超過線路。保底較低不影響實際速度，因為多的部分可以平均借用。
func allocate(line, factor float64, known, active int, expected float64, reservePct int, limit float64) plan {
	p := plan{total: math.Max(line*factor, minRate*2)}
	p.system = math.Max(p.total*systemShare, minRate)
	pool := p.total * (1 - float64(reservePct)/100)
	shares := math.Max(1, math.Max(math.Ceil(float64(known)*spare), math.Ceil(expected)))
	p.guarantee = math.Max(pool/shares, minRate)
	p.ceil = p.total
	if active > 1 {
		p.ceil = p.total * soloShare
	}
	if limit > 0 {
		p.ceil = math.Min(p.ceil, limit)
	}
	p.guarantee = math.Min(p.guarantee, p.ceil)
	return p
}

// differs 判斷新的分配是否值得重新套用；小幅變動忽略，避免不斷改寫所有類別。
func (p plan) differs(q plan) bool {
	far := func(a, b, tol float64) bool { return math.Abs(a-b) > tol*math.Max(a, b) }
	return far(p.total, q.total, 0.005) || far(p.guarantee, q.guarantee, 0.1) || far(p.ceil, q.ceil, 0.005)
}

// tuner 依延遲調整一條線路其中一個方向的速率比例。
type tuner struct {
	factor float64
	bad    int     // 連續幾次「滿載且延遲升高」
	good   int     // 連續幾次延遲正常
	before float64 // 開始調降前的延遲，用來判斷調降有沒有效果
	hold   int     // 還要暫停調降幾次
}

const (
	badTicks  = 3   // 連續這麼多次才開始調降，避免單次抖動就反應
	waitTicks = 10  // 兩次調降的間隔；延遲是約 30 秒的平均，太快會調過頭
	goodTicks = 5   // 連續這麼多次正常才調高一級
	holdTicks = 300 // 調降無效時的暫停次數，約 10 分鐘
)

// newTuner 從最高比例開始。
func newTuner() tuner { return tuner{factor: maxFactor} }

// step 依一次觀測更新比例。
// busy 代表這個方向接近滿載；slow 代表延遲明顯高於平時，或出現大量丟包；rtt 是目前的延遲。
//
// 只有滿載時才調降：沒有滿載卻延遲升高，原因不在頻寬，限速沒有幫助。
// 降到底仍沒有改善時同樣視為與頻寬無關，恢復原本速率並暫停一段時間。
func (t *tuner) step(busy, slow bool, rtt float64) {
	if t.hold > 0 {
		t.hold--
		return
	}
	switch {
	case busy && slow:
		t.good = 0
		if t.bad++; t.bad < badTicks {
			return
		}
		t.bad = badTicks - waitTicks
		if t.factor >= maxFactor {
			t.before = rtt
		}
		if t.factor <= minFactor {
			if rtt > t.before*0.8 {
				t.factor, t.hold = maxFactor, holdTicks
			}
			return
		}
		t.factor = math.Max(minFactor, t.factor*0.92)
	case !slow:
		t.bad = 0
		if t.good++; t.good >= goodTicks {
			t.good = 0
			t.factor = math.Min(maxFactor, t.factor+0.01)
		}
	default: // 延遲高但這一刻沒有滿載：流量本來就會起伏，保留次數，不重新計算
		t.good = 0
	}
}

// baseline 追蹤線路平時的延遲：遇到更低的值立刻採用，否則非常緩慢地上升，
// 讓線路改接其他路徑後也能適應。
type baseline float64

// slow 納入一次量測，回傳延遲是否明顯高於平時。loss 是百分比，大量丟包也視為壅塞。
func (b *baseline) slow(rtt, loss float64) bool {
	if *b == 0 || rtt < float64(*b) {
		*b = baseline(rtt)
	} else {
		*b = baseline(math.Min(rtt, float64(*b)*1.0005))
	}
	base := float64(*b)
	return rtt > base+math.Max(15, base*0.5) || loss >= 5
}
