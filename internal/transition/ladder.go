package transition

import "context"

type Step func(context.Context) error
type Failure func(context.Context, error) error

type Ladder struct {
	Publish, Reobserve, Attempt, Terminal Step
	Refuse, Abort, Unknown                Failure
}

func (l Ladder) Run(ctx context.Context) error {
	if err := l.Publish(ctx); err != nil {
		return l.Refuse(ctx, err)
	}
	if err := l.Reobserve(ctx); err != nil {
		return l.Abort(context.WithoutCancel(ctx), err)
	}
	ctx = context.WithoutCancel(ctx)
	if err := l.Attempt(ctx); err != nil {
		return l.Unknown(ctx, err)
	}
	return l.Terminal(ctx)
}

